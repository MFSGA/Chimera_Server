//! VLESS route words use Xray's PortList JSON representation, including
//! presence semantics. Other port fields keep their existing Chimera syntax.
use serde::{Deserialize, Deserializer, de};

use super::{PortListConfig, PortRangeConfig};

#[derive(Deserialize)]
#[serde(untagged)]
enum Literal {
    Number(u32),
    List(String),
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PortListConfig>, D::Error> {
    let Some(raw) = Option::<Literal>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let mut ranges = Vec::new();
    match raw {
        // infra/conf/common.go appends the JSON number only when nonzero.
        // The router later converts the protobuf uint32 to a 16-bit word.
        Literal::Number(0) => {}
        Literal::Number(n) => ranges.push(single(n as u16)),
        Literal::List(list) => {
            for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let range = parse_item(item).ok_or_else(|| {
                    de::Error::custom("invalid vlessRoute word or range")
                })?;
                ranges.push(range);
            }
        }
    }
    Ok(Some(PortListConfig(ranges)))
}

fn single(value: u16) -> PortRangeConfig {
    PortRangeConfig {
        from: value,
        to: value,
    }
}

fn parse_item(text: &str) -> Option<PortRangeConfig> {
    // An inverted range must stay unsatisfiable, not be sorted.
    let (from, to) = crate::config::def::parse_xray_port_token(text)?;
    Some(PortRangeConfig { from, to })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::rule::RuleConfig;
    use serde_json::{Value, json};

    #[test]
    fn distinguishes_omitted_zero_and_reversed_ranges() {
        let parse = |value: Value| {
            serde_json::from_value::<RuleConfig>(json!({"vlessRoute":value}))
        };
        assert!(parse(Value::Null).unwrap().vless_route.is_none());
        assert_eq!(
            parse(json!("null")).unwrap().vless_route.unwrap().0,
            [single(0)]
        );
        for empty in [json!(0), json!(""), json!(" , ")] {
            assert!(parse(empty).unwrap().vless_route.unwrap().0.is_empty());
        }
        assert_eq!(
            parse(json!("0, 43982-43981, 7-9"))
                .unwrap()
                .vless_route
                .unwrap()
                .0,
            [
                single(0),
                PortRangeConfig {
                    from: 43982,
                    to: 43981
                },
                PortRangeConfig { from: 7, to: 9 }
            ]
        );
        assert_eq!(
            parse(json!(65536)).unwrap().vless_route.unwrap().0,
            [single(0)]
        );
        for invalid in [
            json!([0]),
            json!(true),
            json!(-1),
            json!("65536"),
            json!("1- 2"),
            json!("env:"),
            json!(4294967296_u64),
        ] {
            assert!(parse(invalid).is_err());
        }
    }
}
