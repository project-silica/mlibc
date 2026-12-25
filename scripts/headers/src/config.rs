use std::collections::VecDeque;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

static EMPTY: Value = Value::List(Vec::new());

impl Value {
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines: VecDeque<(usize, String)> = text
            .lines()
            .map(without_comment)
            .filter(|l| !l.trim().is_empty())
            .map(|l| (l.len() - l.trim_start().len(), l.trim().to_owned()))
            .collect();
        let value = block(&mut lines, 0)?;
        match lines.front() {
            Some((_, line)) => Err(format!("cannot read '{line}'")),
            None => Ok(value),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        let Self::Map(entries) = self else { return None };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&EMPTY)
    }

    pub fn text(&self) -> &str {
        if let Self::Text(t) = self { t } else { "" }
    }

    pub fn items(&self) -> &[Value] {
        if let Self::List(l) = self { l } else { &[] }
    }

    pub fn entries(&self) -> &[(String, Value)] {
        if let Self::Map(m) = self { m } else { &[] }
    }

    pub fn has(&self, name: &str) -> bool {
        self.items().iter().any(|v| v.text() == name)
    }

    pub fn pair(&self, name: &str) -> Option<&str> {
        self.items().iter().find_map(|v| v.get(name)).map(Value::text)
    }
}

fn without_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut before = ' ';
    for (at, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted && before.is_whitespace() => return &line[..at],
            _ => {}
        }
        before = c;
    }
    line
}

fn scalar(text: &str) -> Value {
    if text == "[]" {
        return Value::List(Vec::new());
    }
    let bare = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(text);
    Value::Text(bare.to_owned())
}

fn entry(line: &str) -> Option<(String, &str)> {
    let (key, rest) = match line.strip_prefix('"') {
        Some(quoted) => {
            let (key, rest) = quoted.split_once('"')?;
            (key, rest.strip_prefix(':')?)
        }
        None => line.split_once(": ").or_else(|| Some((line.strip_suffix(':')?, "")))?,
    };
    Some((key.to_owned(), rest.trim()))
}

fn block(lines: &mut VecDeque<(usize, String)>, least: usize) -> Result<Value, String> {
    let Some(&(indent, ref first)) = lines.front() else { return Ok(EMPTY.clone()) };
    if indent < least {
        return Ok(EMPTY.clone());
    }
    let is_list = first.starts_with("- ");
    let (mut list, mut map) = (Vec::new(), Vec::new());
    while let Some((at, line)) = lines.front().cloned() {
        if at < indent || (at == indent && line.starts_with("- ") != is_list) {
            break;
        }
        if at > indent {
            return Err(format!("unexpected indentation at '{line}'"));
        }
        lines.pop_front();
        if is_list {
            let item = line[2..].trim_start();
            if entry(item).is_some() {
                let inner = at + line.len() - item.len();
                lines.push_front((inner, item.to_owned()));
                list.push(block(lines, inner)?);
            } else {
                list.push(scalar(item));
            }
        } else {
            let (key, rest) = entry(&line).ok_or_else(|| format!("'{line}' is no entry"))?;
            let value = if rest.is_empty() { block(lines, indent + 1)? } else { scalar(rest) };
            map.push((key, value));
        }
    }
    Ok(if is_list { Value::List(list) } else { Value::Map(map) })
}

#[cfg(test)]
mod tests {
    use super::Value;

    #[test]
    fn nested_lists_and_maps_are_read() {
        let v = Value::parse(concat!(
            "# about\n",
            "none: []\n",
            "\n",
            "names:\n",
            "  - a.h # why\n",
            "  - \"b#c\"\n",
            "same:\n",
            "  - \"struct a\": \"struct b *restrict\"\n",
            "  - cnd_t: \"x\"\n",
            "deep:\n",
            "  \"crate::t\":\n",
            "    - name: \"one\"\n",
            "      replace:\n",
            "        - name: \"two\"\n",
            "          type: \"crate::u\"\n",
            "    - name: \"three\"\n",
        ))
        .unwrap();
        assert!(v.at("none").items().is_empty());
        assert!(v.at("names").has("a.h") && v.at("names").has("b#c"));
        assert_eq!(v.at("same").pair("struct a"), Some("struct b *restrict"));
        assert_eq!(v.at("same").pair("cnd_t"), Some("x"));
        let deep = v.at("deep").at("crate::t").items();
        assert_eq!(deep.len(), 2);
        assert_eq!(deep[0].at("replace").items()[0].at("type").text(), "crate::u");
        assert_eq!(deep[1].at("name").text(), "three");
        assert!(v.at("absent").items().is_empty());
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        assert!(Value::parse("a:\n  - b\n      - c\n").is_err());
        assert!(Value::parse("just words\n").is_err());
    }
}
