//! Каталог стратегий для профиля TLS (tcp/443).
//!
//! Каталог хранится в JSON: встроенная копия лежит в бинарнике, позже её можно
//! подменять файлом с сервера без перевыпуска клиента.

use serde::{Deserialize, Serialize};

pub const EMBEDDED_CATALOG: &str = include_str!("../strategies.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Strategy {
    /// Стабильный идентификатор: по нему сохраняется выбор пользователя.
    pub id: String,
    /// Человекочитаемое название для интерфейса.
    pub name: String,
    /// Аргументы `--lua-desync=` до `--payload=tls_client_hello` (например wssize).
    #[serde(default)]
    pub pre: Vec<String>,
    /// Аргументы `--lua-desync=` после `--payload=tls_client_hello`.
    pub desync: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub version: u32,
    #[serde(default)]
    pub updated: String,
    pub strategies: Vec<Strategy>,
}

impl Catalog {
    pub fn parse(json: &str) -> Result<Self, String> {
        let c: Catalog = serde_json::from_str(json).map_err(|e| format!("каталог стратегий: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    pub fn embedded() -> Self {
        Self::parse(EMBEDDED_CATALOG).expect("встроенный каталог стратегий повреждён")
    }

    pub fn get(&self, id: &str) -> Option<&Strategy> {
        self.strategies.iter().find(|s| s.id == id)
    }

    /// Защита от мусора в каталоге, который может прийти с сервера:
    /// аргументы попадают в командную строку winws2, поэтому разрешён только
    /// узкий набор символов и только имена известных Lua-функций.
    pub fn validate(&self) -> Result<(), String> {
        if self.strategies.is_empty() {
            return Err("каталог стратегий пуст".into());
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.strategies {
            s.validate()?;
            if !seen.insert(s.id.clone()) {
                return Err(format!("повтор id стратегии: {}", s.id));
            }
        }
        Ok(())
    }
}

impl Strategy {
    pub fn new(id: impl Into<String>, name: impl Into<String>, pre: &[&str], desync: &[String]) -> Self {
        Strategy { id: id.into(), name: name.into(), pre: pre.iter().map(|s| s.to_string()).collect(), desync: desync.to_vec() }
    }

    /// Ключ для поиска одинаковых стратегий с разными id.
    pub fn key(&self) -> String {
        format!("{}|{}", self.pre.join(" "), self.desync.join(" "))
    }

    pub fn validate(&self) -> Result<(), String> {
        const FUNCS: &[&str] = &[
            "fake", "multisplit", "multidisorder", "fakedsplit", "fakeddisorder",
            "hostfakesplit", "syndata", "wssize", "tcpseg", "oob", "send", "drop", "pktmod",
        ];
        let s = self;
        if s.id.is_empty() || s.id.len() > 80 || !s.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(format!("некорректный id стратегии: {:?}", s.id));
        }
        if s.desync.is_empty() {
            return Err(format!("у стратегии {} нет действий", s.id));
        }
        for a in s.pre.iter().chain(s.desync.iter()) {
            let func = a.split(':').next().unwrap_or("");
            if !FUNCS.contains(&func) {
                return Err(format!("стратегия {}: неизвестная функция {:?}", s.id, func));
            }
            if !a.chars().all(|c| c.is_ascii_alphanumeric() || ":=,.-+#_".contains(c)) {
                return Err(format!("стратегия {}: недопустимые символы в {:?}", s.id, a));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_is_valid() {
        let c = Catalog::embedded();
        assert!(c.strategies.len() >= 20);
        assert!(c.get("split-1-midsld").is_some());
    }

    #[test]
    fn rejects_shell_injection() {
        let bad = r#"{"version":1,"strategies":[{"id":"x","name":"x","desync":["fake:blob=a\" & calc"]}]}"#;
        assert!(Catalog::parse(bad).is_err());
        let bad2 = r#"{"version":1,"strategies":[{"id":"x","name":"x","desync":["luaexec:code=os.execute()"]}]}"#;
        assert!(Catalog::parse(bad2).is_err());
    }
}
