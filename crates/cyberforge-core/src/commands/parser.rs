#[derive(Debug, Clone)]
pub struct ParsedPipelineStage {
    pub command: String,
    pub args: Vec<String>,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct RedirectOut {
    pub path: String,
    pub append: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedCommandLine {
    pub stages: Vec<ParsedPipelineStage>,
    pub redirect_out: Option<RedirectOut>,
    pub raw: String,
}

pub fn tokenize_shell(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() {
            i += 1;
            current.push(chars[i]);
            i += 1;
            continue;
        }
        if ch == '|' || ch == '>' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if ch == '>' && i + 1 < chars.len() && chars[i + 1] == '>' {
                tokens.push(">>".to_string());
                i += 2;
            } else {
                tokens.push(ch.to_string());
                i += 1;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            i += 1;
            continue;
        }
        current.push(ch);
        i += 1;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn parse_command_line(input: &str) -> ParsedCommandLine {
    let raw = input.trim().to_string();
    let tokens = tokenize_shell(&raw);
    let mut stages = Vec::new();
    let mut redirect_out = None;
    let mut current_tokens: Vec<String> = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "|" {
            if !current_tokens.is_empty() {
                stages.push(ParsedPipelineStage {
                    command: current_tokens[0].clone(),
                    args: current_tokens[1..].to_vec(),
                    raw: current_tokens.join(" "),
                });
                current_tokens.clear();
            }
        } else if tok == ">" || tok == ">>" {
            if let Some(target) = tokens.get(i + 1) {
                redirect_out = Some(RedirectOut {
                    path: target.clone(),
                    append: tok == ">>",
                });
                i += 1;
            }
        } else {
            current_tokens.push(tok.clone());
        }
        i += 1;
    }

    if !current_tokens.is_empty() {
        stages.push(ParsedPipelineStage {
            command: current_tokens[0].clone(),
            args: current_tokens[1..].to_vec(),
            raw: current_tokens.join(" "),
        });
    }

    ParsedCommandLine {
        stages,
        redirect_out,
        raw,
    }
}

pub fn has_flag(args: &[String], flag: &str) -> bool {
    if flag.starts_with("--") {
        return args.iter().any(|a| a == flag);
    }
    let letter = flag.trim_start_matches('-');
    if letter.is_empty() {
        return false;
    }
    args.iter().any(|a| {
        a.starts_with('-')
            && a.len() >= 2
            && !a.starts_with("--")
            && a[1..].chars().all(|c| c.is_ascii_alphabetic())
            && a[1..].contains(letter)
    })
}

pub fn get_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    for (idx, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(idx + 1).map(String::as_str);
        }
    }
    let prefix = format!("{flag}=");
    args.iter()
        .find_map(|a| a.strip_prefix(&prefix))
}
