//! Сравнение версий `major.minor.patch` (числовое, не строковое).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches('v');
        let core = s.split(['-', '+']).next().unwrap_or(s);
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next().unwrap_or("0").parse().ok()?;
        let patch = parts.next().unwrap_or("0").parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Version { major, minor, patch })
    }

    pub fn cmp_version(&self, other: &Version) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// true, если `a` новее `b`. Битые строки считаются «не новее».
pub fn is_newer(a: &str, b: &str) -> bool {
    match (Version::parse(a), Version::parse(b)) {
        (Some(va), Some(vb)) => va.cmp_version(&vb) == std::cmp::Ordering::Greater,
        _ => false,
    }
}

/// true, если `candidate` >= `min`. Если `min` битый — считаем, что проходит.
pub fn at_least(candidate: &str, min: &str) -> bool {
    match (Version::parse(candidate), Version::parse(min)) {
        (Some(vc), Some(vm)) => vc.cmp_version(&vm) != std::cmp::Ordering::Less,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_comparison() {
        assert!(is_newer("2.0.0", "1.10.4"));
        assert!(!is_newer("1.10.4", "2.0.0"));
        assert!(!is_newer("2.0.0", "2.0.0"));
        assert!(is_newer("2.0.1", "2.0.0"));
        assert!(is_newer("2.1.0", "2.0.9"));
    }

    #[test]
    fn parse_variants() {
        assert_eq!(Version::parse("v2.0.0"), Some(Version { major: 2, minor: 0, patch: 0 }));
        assert_eq!(Version::parse("2.0"), Some(Version { major: 2, minor: 0, patch: 0 }));
        assert!(Version::parse("abc").is_none());
        assert!(Version::parse("1.2.3.4").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn gate_checks() {
        assert!(at_least("0.1.0", "0.1.0"));
        assert!(at_least("0.2.0", "0.1.0"));
        assert!(!at_least("0.0.9", "0.1.0"));
        assert!(at_least("0.1.0", "garbage"));
    }
}
