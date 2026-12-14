//! Translate RE2 regex syntax into the dialect of the Rust `regex` crate.

pub fn normalize_regex(go_regex: &str) -> Result<String, String> {
    let chars: Vec<char> = go_regex.chars().collect();
    let mut out = String::with_capacity(go_regex.len() + 8);
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                let Some(&next) = chars.get(i + 1) else {
                    return Err("dangling backslash".to_string());
                };
                match next {
                    'd' | 'w' | 's' => {
                        let class = match next {
                            'd' => "0-9",
                            'w' => "0-9A-Za-z_",
                            _ => r"\t\n\f\r ",
                        };
                        if in_class {
                            out.push_str(class);
                        } else {
                            out.push('[');
                            out.push_str(class);
                            out.push(']');
                        }
                        i += 2;
                    }
                    'D' | 'W' | 'S' if !in_class => {
                        let class = match next {
                            'D' => "^0-9",
                            'W' => "^0-9A-Za-z_",
                            _ => "^ \\t\\n\\f\\r",
                        };
                        out.push('[');
                        out.push_str(class);
                        out.push(']');
                        i += 2;
                    }
                    'D' | 'W' | 'S' => {
                        return Err(format!("unsupported in-class escape \\{next}"));
                    }
                    'C' => return Err("unsupported escape \\C".to_string()),
                    'Q' => {
                        i += 2;
                        let mut closed = false;
                        while i < chars.len() {
                            if chars[i] == '\\' && chars.get(i + 1) == Some(&'E') {
                                i += 2;
                                closed = true;
                                break;
                            }
                            let ch = chars[i];
                            if !ch.is_alphanumeric() && !ch.is_whitespace() {
                                out.push('\\');
                            }
                            out.push(ch);
                            i += 1;
                        }
                        if !closed {
                            return Err("unterminated \\Q".to_string());
                        }
                    }
                    '0'..='7' => {
                        let mut digits = String::new();
                        let mut j = i + 1;
                        while j < chars.len() && digits.len() < 3 && ('0'..='7').contains(&chars[j])
                        {
                            digits.push(chars[j]);
                            j += 1;
                        }
                        let value = u32::from_str_radix(&digits, 8).map_err(|e| e.to_string())?;
                        out.push_str(&format!("\\x{{{:x}}}", value));
                        i = j;
                    }
                    _ => {
                        out.push('\\');
                        out.push(next);
                        i += 2;
                    }
                }
            }
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                i += 1;
            }
            ']' if in_class => {
                in_class = false;
                out.push(']');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_shorthands_become_ascii() {
        assert_eq!(
            normalize_regex(r"a\d\w\s").unwrap(),
            r"a[0-9][0-9A-Za-z_][\t\n\f\r ]"
        );
        assert_eq!(normalize_regex(r"[\d\w]").unwrap(), r"[0-90-9A-Za-z_]");
    }

    #[test]
    fn escaped_backslash_is_untouched() {
        assert_eq!(normalize_regex(r"\\d").unwrap(), r"\\d");
    }

    #[test]
    fn quoted_literal_is_escaped() {
        assert_eq!(normalize_regex(r"\Qa.b\E").unwrap(), r"a\.b");
    }

    #[test]
    fn octal_escape_becomes_hex() {
        assert_eq!(normalize_regex(r"\101").unwrap(), r"\x{41}");
    }

    #[test]
    fn unsupported_construct_is_an_error() {
        assert!(normalize_regex(r"\C").is_err());
    }

    #[test]
    fn negated_shorthands_become_classes_outside_only() {
        assert_eq!(
            normalize_regex(r"\D\W\S").unwrap(),
            r"[^0-9][^0-9A-Za-z_][^ \t\n\f\r]"
        );
        assert!(normalize_regex(r"[\W\S]").is_err());
    }

    #[test]
    fn non_capturing_prefix_regex_survives() {
        let s = r"(?i:accuweather)(?:.|[\n\r]){0,40}?([a-z0-9A-Z\%]{35})\b";
        assert_eq!(normalize_regex(s).unwrap(), s);
    }
}
