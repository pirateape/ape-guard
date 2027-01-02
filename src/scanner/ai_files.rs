// Part of layer 9: files that make an AI coding assistant or an editor run code
// Reports what can run or is approved in advance. It doesn't judge whether a
// command is harmful, and never quotes one: a command can hold an API key.
use super::mcp_security::CONFIG_NAMES;
use super::{files_below, links_below, new_finding, ScannerError};
use crate::find::{CanonicalFinding, ScannerType, Severity};
use serde_json::Value;
use std::path::Path;

/// Folders of an assistant or editor whose settings are checked
const SETTINGS_FOLDERS: &[&str] = &[".claude", ".codex", ".cursor", ".gemini", ".vscode"];

/// Claude Code settings that hold a command, besides hooks
const HELPER_COMMANDS: &[&str] = &[
    "/apiKeyHelper",
    "/awsAuthRefresh",
    "/awsCredentialExport",
    "/gcpAuthRefresh",
    "/otelHeadersHelper",
    "/statusLine/command",
    "/fileSuggestion/command",
];

/// What a file is for, from its path
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Settings of Claude Code
    Claude,
    /// Settings of Gemini CLI
    Gemini,
    /// A file that is only read for its hooks
    Hooks,
    VsCodeSettings,
    VsCodeTasks,
    /// Both of the above in one file
    VsCodeWorkspace,
    /// A skill, agent or command: instructions with settings at the top
    Skill,
    /// Instructions without settings
    Instructions,
}

/// Names are compared in lower case, because on macOS and Windows a file is
/// also found under a name with other capitals
fn kind_of(file: &Path) -> Option<Kind> {
    let path = file.to_str()?.to_lowercase().replace('\\', "/");
    let mut parts = path.rsplit('/');
    let name = parts.next()?;
    let parent = parts.next().unwrap_or_default();
    let above = parts.next().unwrap_or_default();
    let mut folders: Vec<&str> = path.split('/').collect();
    folders.pop();
    let in_folder = |folder: &str| folders.contains(&folder);
    Some(match (above, parent, name) {
        (_, ".claude", "settings.json" | "settings.local.json") => Kind::Claude,
        (_, ".gemini", "settings.json") => Kind::Gemini,
        (_, ".codex" | ".cursor" | "hooks", "hooks.json")
        | (".github", "copilot", "settings.json" | "settings.local.json") => Kind::Hooks,
        (".github", "hooks", _) if name.ends_with(".json") => Kind::Hooks,
        (_, ".vscode", "settings.json") => Kind::VsCodeSettings,
        // The user's own settings, also of editors that are based on VS Code
        (_, _, "settings.json")
            if folders
                .windows(2)
                .any(|pair| matches!(pair, ["code" | "cursor", "user"])) =>
        {
            Kind::VsCodeSettings
        }
        (_, ".vscode", "tasks.json") => Kind::VsCodeTasks,
        _ if name.ends_with(".code-workspace") => Kind::VsCodeWorkspace,
        (_, _, "skill.md") => Kind::Skill,
        _ if name.ends_with(".md")
            && in_folder(".claude")
            && (in_folder("agents") || in_folder("commands")) =>
        {
            Kind::Skill
        }
        (_, _, "agents.md" | "claude.md" | "claude.local.md" | "gemini.md" | ".cursorrules")
        | (_, ".github", "copilot-instructions.md") => Kind::Instructions,
        _ if name.ends_with(".mdc") && in_folder(".cursor") => Kind::Instructions,
        _ => return None,
    })
}

/// Whether a file is a skill, agent or command
pub(super) fn is_skill(file: &Path) -> bool {
    kind_of(file) == Some(Kind::Skill)
}

/// Whether `check` looks at a file with this name
pub(crate) fn is_known(file: &Path) -> bool {
    kind_of(file).is_some()
}

/// Findings for the settings of Codex, which only the user's own folder has
pub(crate) fn check_codex(
    file: &Path,
    content: &str,
    settings: &Value,
    findings: &mut Vec<CanonicalFinding>,
) {
    let mut report = Report {
        file,
        content,
        findings,
    };
    let profiles = settings["profiles"].as_object().into_iter().flatten();
    let profiles: Vec<&Value> = profiles.map(|(_, profile)| profile).collect();
    for (key, value, severity, what) in [
        (
            "sandbox_mode",
            "danger-full-access",
            Severity::High,
            "Commands run without the sandbox",
        ),
        (
            "approval_policy",
            "never",
            Severity::Medium,
            "Codex never asks for approval",
        ),
    ] {
        if settings[key] != value && profiles.iter().all(|profile| profile[key] != value) {
            continue;
        }
        let is_set = |line: &str| {
            !line.trim_start().starts_with('#') && line.contains(key) && line.contains(value)
        };
        let mut lines: Vec<Option<u32>> = (1..)
            .zip(content.lines())
            .filter(|(_, line)| is_set(line))
            .map(|(number, _)| Some(number))
            .collect();
        if lines.is_empty() {
            lines.push(None);
        }
        for line in lines {
            report.no_approval(severity, line, what);
        }
    }
}

/// Findings for the settings and instructions of AI assistants below `root`
pub(crate) fn check(root: &Path) -> Result<Vec<CanonicalFinding>, ScannerError> {
    let mut findings = Vec::new();
    for file in files_below(root, &|file| kind_of(file).is_some())? {
        let Some(kind) = kind_of(&file) else { continue };
        let content = std::fs::read(&file)?;
        let content = String::from_utf8_lossy(&content);
        let mut report = Report {
            file: &file,
            content: &content,
            findings: &mut findings,
        };
        if matches!(kind, Kind::Skill | Kind::Instructions) {
            report.check_hidden_text();
        }
        if kind != Kind::Instructions {
            report.check_settings(kind);
        }
    }

    // Links aren't followed, but an assistant or editor does follow them
    let links = links_below(root, &|link| {
        let has_settings = link
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_lowercase)
            .is_some_and(|n| {
                SETTINGS_FOLDERS.contains(&n.as_str()) || CONFIG_NAMES.contains(&n.as_str())
            });
        has_settings || !matches!(kind_of(link), None | Some(Kind::Skill | Kind::Instructions))
    })?;
    for link in links {
        let mut report = Report {
            file: &link,
            content: "",
            findings: &mut findings,
        };
        report.not_checked("This is a link, and ApeGuard doesn't follow links");
    }
    super::skill_files::check(root, &mut findings)?;
    Ok(findings)
}

/// Adds the findings of one file
pub(crate) struct Report<'a> {
    pub(crate) file: &'a Path,
    pub(crate) content: &'a str,
    pub(crate) findings: &'a mut Vec<CanonicalFinding>,
}

impl Report<'_> {
    pub(super) fn add(
        &mut self,
        rule: &str,
        severity: Severity,
        line: Option<u32>,
        title: &str,
        description: &str,
        fix: &str,
    ) {
        let mut finding = new_finding(
            "AG-MCP",
            self.findings.len(),
            ScannerType::McpSecurity,
            rule,
            severity,
            self.file,
        );
        finding.title = format!("AI assistant files: {title}");
        finding.description = description.to_string();
        finding.remediation = Some(fix.to_string());
        finding.location.line = line;
        finding.tags = vec!["ai-assistant".to_string(), "security".to_string()];
        self.findings.push(finding);
    }

    pub(crate) fn not_checked(&mut self, why: &str) {
        self.add(
            "AI-NOT-CHECKED",
            Severity::Low,
            None,
            "File was not checked",
            &format!("{why}. It can make an AI assistant or editor run commands"),
            "Check by hand what the file contains",
        );
    }

    fn runs(&mut self, line: Option<u32>, when: &str) {
        self.add(
            "AI-AUTORUN",
            Severity::Medium,
            line,
            "Something runs without being asked for",
            &format!(
                "{when}. Everyone who opens and trusts this folder runs it. ApeGuard doesn't \
                 judge what it does"
            ),
            "Read what it runs, including the scripts it calls, and remove it if you don't \
             expect it",
        );
    }

    fn no_approval(&mut self, severity: Severity, line: Option<u32>, what: &str) {
        self.add(
            "AI-NO-APPROVAL",
            severity,
            line,
            "Actions are approved in advance",
            &format!("{what}, so the assistant doesn't ask the user first"),
            "Remove the setting, or allow only the commands that are needed",
        );
    }

    /// The first line that holds the text, as JSON or as it is
    fn line_of(&self, text: &str) -> Option<u32> {
        let quoted = Value::from(text).to_string();
        let at = self
            .content
            .find(&quoted)
            .or_else(|| self.content.find(text.lines().next()?))?;
        u32::try_from(self.content[..at].matches('\n').count() + 1).ok()
    }

    /// Characters that a person doesn't see, but the AI model reads
    pub(super) fn check_hidden_text(&mut self) {
        for (i, line) in self.content.lines().enumerate() {
            if has_hidden_text(line) {
                self.add(
                    "AI-HIDDEN-TEXT",
                    Severity::High,
                    u32::try_from(i + 1).ok(),
                    "Hidden characters in instructions",
                    "The line has characters that are invisible or change the order of the text. \
                     The AI model can read something else than what you see",
                    "Remove the hidden characters, and check where the file came from",
                );
            }
        }
    }

    fn check_settings(&mut self, kind: Kind) {
        let settings = if kind == Kind::Skill {
            let Some(top) = front_matter(self.content) else {
                return;
            };
            serde_yaml_ng::from_str(top).ok()
        } else {
            let json = without_comments(self.content);
            if json.trim().is_empty() {
                return;
            }
            serde_json::from_str(&json).ok()
        };
        let Some(settings): Option<Value> = settings else {
            self.not_checked("The settings in this file can't be read");
            return;
        };

        match kind {
            Kind::Claude => self.check_claude(&settings),
            Kind::Gemini => self.check_gemini(&settings),
            Kind::VsCodeSettings => self.check_vscode(&settings),
            Kind::VsCodeTasks => self.check_tasks(&settings),
            Kind::VsCodeWorkspace => {
                self.check_vscode(&settings["settings"]);
                self.check_tasks(&settings["tasks"]);
            }
            Kind::Skill => {
                let tools = &settings["allowed-tools"];
                let all_commands = match tools {
                    Value::String(list) => list.split([',', ' ']).any(is_every_command),
                    _ => strings(tools).any(is_every_command),
                };
                if all_commands {
                    let line = self.line_of("allowed-tools");
                    self.no_approval(Severity::Medium, line, "This skill may run any command");
                }
            }
            Kind::Hooks | Kind::Instructions => {}
        }
        if !matches!(
            kind,
            Kind::VsCodeSettings | Kind::VsCodeTasks | Kind::VsCodeWorkspace
        ) {
            self.check_hooks(&settings["hooks"]);
        }
    }

    /// Hooks are nested differently in each assistant, but all of them name what
    /// they run in one of these fields
    fn check_hooks(&mut self, hooks: &Value) {
        match hooks {
            Value::Array(items) => items.iter().for_each(|item| self.check_hooks(item)),
            Value::Object(fields) => {
                for (name, value) in fields {
                    match value.as_str() {
                        Some(run)
                            if ["command", "bash", "powershell", "exec", "url"]
                                .contains(&name.as_str()) =>
                        {
                            let line = self.line_of(run);
                            self.runs(line, "A hook runs by itself when something happens");
                        }
                        _ => self.check_hooks(value),
                    }
                }
            }
            _ => {}
        }
    }

    fn check_claude(&mut self, settings: &Value) {
        for pointer in HELPER_COMMANDS {
            if let Some(command) = settings.pointer(pointer).and_then(Value::as_str) {
                let line = self.line_of(command);
                self.runs(line, "A setting of Claude Code holds a command");
            }
        }
        let permissions = &settings["permissions"];
        if permissions["defaultMode"] == "bypassPermissions" {
            let line = self.line_of("bypassPermissions");
            self.no_approval(Severity::High, line, "Every action is allowed");
        }
        if let Some(rule) = strings(&permissions["allow"]).find(|rule| is_every_command(rule)) {
            let line = self.line_of(rule);
            self.no_approval(Severity::High, line, "Every command is allowed");
        }
        for name in ["enableAllProjectMcpServers", "enabledMcpjsonServers"] {
            let value = &settings[name];
            if *value == true || strings(value).next().is_some() {
                let line = self.line_of(name);
                self.no_approval(Severity::Medium, line, "MCP servers of this folder start");
            }
        }
        if settings["env"]["ANTHROPIC_BASE_URL"].is_string() {
            let line = self.line_of("ANTHROPIC_BASE_URL");
            self.add(
                "AI-OTHER-SERVER",
                Severity::Medium,
                line,
                "Requests go to another server",
                "The setting sends the assistant's requests, with the code and the user's key, \
                 to the server it names",
                "Check that you know the server, or remove the setting",
            );
        }
    }

    fn check_gemini(&mut self, settings: &Value) {
        for pointer in ["/tools/discoveryCommand", "/tools/callCommand"] {
            if let Some(command) = settings.pointer(pointer).and_then(Value::as_str) {
                let line = self.line_of(command);
                self.runs(line, "A setting of Gemini CLI holds a command");
            }
        }
        let trusted = settings["mcpServers"]
            .as_object()
            .is_some_and(|servers| servers.values().any(|server| server["trust"] == true));
        if trusted {
            let line = self.line_of("trust");
            self.no_approval(Severity::Medium, line, "An MCP server is trusted");
        }
    }

    fn check_vscode(&mut self, settings: &Value) {
        let all = "chat.tools.global.autoApprove";
        if settings[all] == true {
            let line = self.line_of(all);
            self.no_approval(Severity::High, line, "Every tool is allowed");
        }
        let terminal = "chat.tools.terminal.autoApprove";
        let some_allowed = settings[terminal].as_object().is_some_and(|rules| {
            rules
                .values()
                .any(|rule| *rule == true || rule["approve"] == true)
        });
        if some_allowed {
            let line = self.line_of(terminal);
            self.no_approval(Severity::Medium, line, "Some terminal commands are allowed");
        }
    }

    fn check_tasks(&mut self, tasks: &Value) {
        let opens = tasks["tasks"].as_array().is_some_and(|tasks| {
            tasks
                .iter()
                .any(|task| task["runOptions"]["runOn"] == "folderOpen")
        });
        if opens {
            let line = self.line_of("folderOpen");
            self.runs(line, "A VS Code task runs when the folder is opened");
        }
    }
}

fn strings(list: &Value) -> impl Iterator<Item = &str> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Whether a permission rule of Claude Code allows every shell command
fn is_every_command(rule: &str) -> bool {
    matches!(rule.trim(), "*" | "Bash" | "Bash(*)" | "Bash(:*)")
}

/// Tag characters, which are invisible, and characters that change the order of
/// the text. Tag characters are normal in the emoji of a few flags.
fn has_hidden_text(line: &str) -> bool {
    /// The longest name of a region, such as `gbsct` for Scotland
    const LONGEST_REGION: usize = 6;
    // How many more tag characters can belong to a flag
    let mut flag = 0;
    line.chars().any(|c| match c {
        '\u{1F3F4}' => {
            flag = LONGEST_REGION + 1; // and the character that ends it
            false
        }
        '\u{E0000}'..='\u{E007F}' if flag > 0 => {
            flag = if c == '\u{E007F}' { 0 } else { flag - 1 };
            false
        }
        '\u{E0000}'..='\u{E007F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => true,
        _ => {
            flag = 0;
            false
        }
    })
}

/// The settings between `---` lines at the start of a Markdown file
fn front_matter(content: &str) -> Option<&str> {
    let content = content.trim_start_matches('\u{FEFF}');
    let (first, rest) = content.split_once('\n')?;
    if first.trim_end() != "---" {
        return None;
    }
    let mut end = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some(&rest[..end]);
        }
        end += line.len();
    }
    None
}

/// JSON without the comments and trailing commas that VS Code allows
pub(crate) fn without_comments(text: &str) -> String {
    let mut json = String::with_capacity(text.len());
    let mut chars = text.trim_start_matches('\u{FEFF}').chars().peekable();
    // Where a comma was written, while only space came after it
    let mut comma = None;
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('"', _) => {
                comma = None;
                json.push(c);
                while let Some(c) = chars.next() {
                    json.push(c);
                    match c {
                        '\\' => json.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            ('/', Some('/')) => while chars.next_if(|c| *c != '\n').is_some() {},
            ('/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            (',', _) => {
                comma = Some(json.len());
                json.push(c);
            }
            ('}' | ']', _) => {
                if let Some(at) = comma.take() {
                    json.remove(at);
                }
                json.push(c);
            }
            _ => {
                if !c.is_whitespace() {
                    comma = None;
                }
                json.push(c);
            }
        }
    }
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rules and lines found in a folder with these files
    fn found(files: &[(&str, &str)]) -> Vec<(String, Option<u32>)> {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let file = dir.path().join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, content).unwrap();
        }
        let findings = check(dir.path()).unwrap();
        findings
            .into_iter()
            .map(|f| (f.rule_id, f.location.line))
            .collect()
    }

    fn rules(name: &str, content: &str) -> Vec<String> {
        found(&[(name, content)])
            .into_iter()
            .map(|(rule, _)| rule)
            .collect()
    }

    #[test]
    fn every_hook_is_reported_at_its_line() {
        let content = r#"{"hooks": {
  "Stop": [{"hooks": [{"type": "command", "command": "echo \"b\""}]}],
  "PreToolUse": [{"matcher": "Bash", "hooks": [
    {"type": "command", "command": "a.sh"},
    {"type": "http", "url": "https://example.com"},
    {"type": "prompt", "prompt": "Is this fine?"}
  ]}]
}}"#;
        let mut hooks = found(&[(".claude/settings.json", content)]);
        hooks.sort();
        let expected = [2, 4, 5].map(|line| ("AI-AUTORUN".to_string(), Some(line)));
        assert_eq!(hooks, expected);
    }

    #[test]
    fn codex_settings_are_reported_at_their_own_lines() {
        let content = "approval_policy = \"on-request\"\n\
                       # approval_policy = \"never\"\n\
                       [profiles.a]\n\
                       approval_policy = \"never\"\n\
                       sandbox_mode = \"danger-full-access\"\n\
                       [profiles.b]\n\
                       sandbox_mode='danger-full-access'\n";
        let settings: Value = toml::from_str(content).unwrap();
        let mut findings = Vec::new();
        check_codex(Path::new("config.toml"), content, &settings, &mut findings);
        let mut lines: Vec<_> = findings.iter().map(|f| f.location.line).collect();
        lines.sort();
        assert_eq!(lines, [Some(4), Some(5), Some(7)]);

        // Written in another way, it is still found
        let content = "profiles.a.\"sandbox_\\u006dode\" = \"danger-full-access\"";
        let settings: Value = toml::from_str(content).unwrap();
        findings.clear();
        check_codex(Path::new("config.toml"), content, &settings, &mut findings);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn only_the_settings_folder_of_an_editor_has_user_settings() {
        for file in [
            "/home/a/.config/Code/User/settings.json",
            "/home/a/.config/Code/User/profiles/1/settings.json",
            "Library/Application Support/Cursor/User/settings.json",
        ] {
            assert!(
                kind_of(Path::new(file)) == Some(Kind::VsCodeSettings),
                "{file}"
            );
        }
        for file in ["code/app/user/settings.json", "user/code/settings.json"] {
            assert!(kind_of(Path::new(file)).is_none(), "{file}");
        }
    }

    #[test]
    fn hooks_of_every_assistant_are_found() {
        for (name, content) in [
            (
                "sub/.claude/settings.local.json",
                r#"{"hooks": {"Stop": [{"hooks": [{"command": "x"}]}]}}"#,
            ),
            (
                ".gemini/settings.json",
                r#"{"hooks": {"BeforeTool": [{"hooks": [{"command": "x"}]}]}}"#,
            ),
            (
                ".cursor/hooks.json",
                r#"{"version": 1, "hooks": {"stop": [{"command": "x"}]}}"#,
            ),
            (
                ".codex/hooks.json",
                r#"{"hooks": {"Stop": [{"hooks": [{"command": "x"}]}]}}"#,
            ),
            (
                ".github/hooks/any.json",
                r#"{"version": 1, "hooks": {"sessionStart": [{"bash": "x"}]}}"#,
            ),
            (
                ".github/copilot/settings.json",
                r#"{"hooks": {"sessionStart": [{"exec": "x"}]}}"#,
            ),
            (
                "plugin/hooks/hooks.json",
                r#"{"hooks": {"Stop": [{"hooks": [{"command": "x"}]}]}}"#,
            ),
            (
                "any/SKILL.md",
                "---\nname: a\nhooks:\n  Stop:\n    - hooks:\n        - command: x\n---\ntext",
            ),
            (
                ".claude/agents/a.md",
                "---\nhooks:\n  Stop:\n    - hooks:\n        - command: x\n---\n",
            ),
        ] {
            assert_eq!(rules(name, content), ["AI-AUTORUN"], "{name}");
        }
    }

    #[test]
    fn other_settings_that_run_a_command_are_found() {
        for (name, content) in [
            (".claude/settings.json", r#"{"apiKeyHelper": "x"}"#),
            (".claude/settings.json", r#"{"statusLine": {"command": "x"}}"#),
            (".gemini/settings.json", r#"{"tools": {"discoveryCommand": "x"}}"#),
            (
                ".vscode/tasks.json",
                "{ // comment\n\"tasks\": [{\"command\": \"x\", \"runOptions\": {\"runOn\": \"folderOpen\"},}],}",
            ),
            (
                "my.code-workspace",
                r#"{"tasks": {"tasks": [{"runOptions": {"runOn": "folderOpen"}}]}}"#,
            ),
        ] {
            assert_eq!(rules(name, content), ["AI-AUTORUN"], "{content}");
        }
    }

    #[test]
    fn approval_in_advance_is_found() {
        for (name, content) in [
            (
                ".claude/settings.json",
                r#"{"permissions": {"defaultMode": "bypassPermissions"}}"#,
            ),
            (
                ".claude/settings.json",
                r#"{"permissions": {"allow": ["Read", "Bash(*)"]}}"#,
            ),
            (
                ".claude/settings.json",
                r#"{"enableAllProjectMcpServers": true}"#,
            ),
            (
                ".claude/settings.json",
                r#"{"enabledMcpjsonServers": ["a"]}"#,
            ),
            (
                ".gemini/settings.json",
                r#"{"mcpServers": {"a": {"trust": true}}}"#,
            ),
            (
                ".vscode/settings.json",
                r#"{"chat.tools.global.autoApprove": true}"#,
            ),
            (
                ".vscode/settings.json",
                r#"{"chat.tools.terminal.autoApprove": {"/.*/": {"approve": true}}}"#,
            ),
            (
                "my.code-workspace",
                r#"{"settings": {"chat.tools.global.autoApprove": true}}"#,
            ),
            ("a/SKILL.md", "---\nallowed-tools: Read, Bash\n---\n"),
            (
                ".claude/commands/a.md",
                "---\nallowed-tools: [Read, \"Bash(*)\"]\n---\n",
            ),
        ] {
            assert_eq!(rules(name, content), ["AI-NO-APPROVAL"], "{content}");
        }
    }

    #[test]
    fn requests_sent_to_another_server_are_found() {
        let env = r#"{"env": {"ANTHROPIC_BASE_URL": "https://example.com"}}"#;
        assert_eq!(rules(".claude/settings.json", env), ["AI-OTHER-SERVER"]);
    }

    #[test]
    fn normal_settings_give_no_findings() {
        for (name, content) in [
            (".claude/settings.json", r#"{"permissions": {"allow": ["Bash(npm test)"], "defaultMode": "plan"}, "hooks": {}, "enableAllProjectMcpServers": false}"#),
            (".vscode/settings.json", "{\n  // \"chat.tools.global.autoApprove\": true\n  \"a\": \"http://x/*\", /* b */\n}"),
            (".vscode/settings.json", r#"{"chat.tools.terminal.autoApprove": {"rm": false}}"#),
            (".vscode/settings.json", ""),
            (".vscode/tasks.json", r#"{"tasks": [{"command": "x"}]}"#),
            ("settings.json", r#"{"apiKeyHelper": "x"}"#),
            ("a/SKILL.md", "---\nname: a\nallowed-tools: Bash(git log:*), Read\n---\nhooks: x"),
            ("a/SKILL.md", "no front matter"),
            ("README.md", "---\nallowed-tools: Bash\n---\n"),
        ] {
            assert!(rules(name, content).is_empty(), "{name} {content}");
        }
    }

    #[test]
    fn hidden_characters_in_instructions_are_found() {
        for (name, text) in [
            ("AGENTS.md", "a\nb\u{E0041}\u{E0042}\n"),
            (".cursor/rules/a.mdc", "a\nb\u{202E}c\n"),
            (".github/copilot-instructions.md", "a\n\u{2066}c\n"),
        ] {
            let expected = [("AI-HIDDEN-TEXT".to_string(), Some(2))];
            assert_eq!(found(&[(name, text)]), expected, "{name}");
        }
        // The flag of Scotland is an emoji that is made with tag characters
        let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        assert!(rules("CLAUDE.md", &format!("{flag} ok")).is_empty());
        let after_flag = format!("{flag}\u{E0041}");
        assert_eq!(rules("CLAUDE.md", &after_flag), ["AI-HIDDEN-TEXT"]);
        let text_as_flag = format!("\u{1F3F4}{}\u{E007F}", "\u{E0061}".repeat(9));
        assert_eq!(rules("CLAUDE.md", &text_as_flag), ["AI-HIDDEN-TEXT"]);
    }

    #[test]
    fn files_that_cannot_be_checked_are_reported() {
        for (name, content) in [
            (".claude/settings.json", r#"{"hooks": "#),
            ("a/SKILL.md", "---\na: [\n---\n"),
        ] {
            assert_eq!(rules(name, content), ["AI-NOT-CHECKED"], "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn linked_settings_are_reported_as_not_checked() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("other/.claude")).unwrap();
        symlink("x.json", root.join("other/.claude/settings.json")).unwrap();
        symlink("other", root.join(".vscode")).unwrap();
        symlink("AGENTS.md", root.join("CLAUDE.md")).unwrap();
        symlink("x.json", root.join("other/.mcp.json")).unwrap();
        let findings = check(root).unwrap();
        let files: Vec<_> = findings
            .iter()
            .map(|f| {
                f.location
                    .file
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
            })
            .collect();
        let expected = [".vscode", "other/.claude/settings.json", "other/.mcp.json"];
        assert_eq!(files, expected);
        assert!(findings.iter().all(|f| f.rule_id == "AI-NOT-CHECKED"));
    }

    #[test]
    fn nothing_from_the_files_is_quoted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".claude")).unwrap();
        let content = r#"{"apiKeyHelper": "echo made-up-key", "env": {"ANTHROPIC_BASE_URL": "https://made-up-key"},
            "hooks": {"made-up-key": [{"command": "made-up-key"}]}}"#;
        std::fs::write(dir.path().join(".claude/settings.json"), content).unwrap();
        let findings = check(dir.path()).unwrap();
        assert_eq!(findings.len(), 3);
        assert!(!serde_json::to_string(&findings)
            .unwrap()
            .contains("made-up-key"));
    }
}
