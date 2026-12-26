//! Сборка командной строки Windows из списка аргументов.
//!
//! Аргументы передаются elevated-helper'у строкой. Правила экранирования совпадают
//! с разбором `CommandLineToArgvW` (то, что делает std::env::args в Rust на Windows),
//! поэтому аргумент с пробелами (например, `general (ALT)`) приходит целым.

/// Экранировать один аргумент по правилам MSVCRT.
pub fn quote_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // обратные слеши перед кавычкой удваиваются, сама кавычка экранируется
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    // обратные слеши в конце удваиваются, иначе закрывающая кавычка будет экранирована
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

/// Собрать командную строку из аргументов.
pub fn join_args(args: &[String]) -> String {
    args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Разбор по правилам CommandLineToArgvW (для проверки круговым тестом).
    fn parse_windows_cmdline(s: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        let mut have = false;
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '\\' {
                let mut n = 0;
                while i < chars.len() && chars[i] == '\\' {
                    n += 1;
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    for _ in 0..n / 2 {
                        cur.push('\\');
                    }
                    if n % 2 == 1 {
                        cur.push('"');
                        i += 1;
                    }
                } else {
                    for _ in 0..n {
                        cur.push('\\');
                    }
                }
                have = true;
                continue;
            }
            if c == '"' {
                in_q = !in_q;
                have = true;
                i += 1;
                continue;
            }
            if c == ' ' && !in_q {
                if have {
                    args.push(std::mem::take(&mut cur));
                    have = false;
                }
                i += 1;
                continue;
            }
            cur.push(c);
            have = true;
            i += 1;
        }
        if have {
            args.push(cur);
        }
        args
    }

    #[test]
    fn plain_args_are_not_quoted() {
        assert_eq!(quote_arg("--strategy"), "--strategy");
        assert_eq!(quote_arg("1024-65535"), "1024-65535");
    }

    #[test]
    fn strategy_with_spaces_roundtrips() {
        let args: Vec<String> = ["install-service", "--strategy", "general (ALT)", "--ipset-mode", "loaded"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let line = join_args(&args);
        assert_eq!(parse_windows_cmdline(&line), args);
    }

    #[test]
    fn roundtrip_tricky_values() {
        let samples = [
            "",
            "a b",
            "say \"hi\"",
            "trailing\\",
            "back\\\\\"slash",
            "tab\tinside",
            "quote'and’curly",
            "(paren) & pipe|",
            "C:\\Program Files\\NODUS\\",
        ];
        for s in samples {
            let args = vec![s.to_string(), "x".to_string()];
            let line = join_args(&args);
            assert_eq!(parse_windows_cmdline(&line), args, "line={line}");
        }
    }
}
