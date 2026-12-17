//! Legacy thermal display from the publisher's explicitly mapped RESP keys.
//! A nil GET intentionally does not distinguish a hidden row from an absent row.

use serde_json::{json, Map, Value};

use super::fleet::AuthenticatedFleet;
use super::{fleet::api_error, unix_now, SessionFleet};
use crate::controller::Reply;

const LABELS: [&str; 3] = ["t420", "730xd", "t320"];
const MAX_OBSERVATION_BYTES: usize = 16 * 1024;
const MAX_AGE_SECONDS: i64 = 86_400;

pub fn validate_sources(sources: &[(String, usize)], seed_count: usize) -> Result<(), String> {
    if sources.len() > LABELS.len()
        || sources
            .iter()
            .any(|(label, index)| !LABELS.contains(&label.as_str()) || *index >= seed_count)
        || sources.iter().enumerate().any(|(i, (label, index))| {
            sources[..i]
                .iter()
                .any(|(prior, prior_index)| prior == label || prior_index == index)
        })
    {
        return Err(
            "thermal nodes require unique t420/730xd/t320 labels and unique explicit seed indices"
                .into(),
        );
    }
    Ok(())
}

fn numeric(value: &Value) -> bool {
    value
        .as_f64()
        .is_some_and(|v| v.is_finite() && (0.0..=100_000.0).contains(&v))
}

fn observation(bytes: &[u8], label: &str, now: i64) -> Option<Value> {
    if bytes.len() > MAX_OBSERVATION_BYTES {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let obj = value.as_object()?;
    if obj.get("node")?.as_str()? != label || obj.get("tier")?.as_str()? != "T2" {
        return None;
    }
    let ts = obj.get("ts")?.as_i64()?;
    let age = now.checked_sub(ts)?;
    if !(-5..=MAX_AGE_SECONDS).contains(&age) {
        return None;
    }
    let profile = obj.get("profile")?.as_str()?;
    if profile.len() > 64
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        return None;
    }
    let temps = obj.get("cpu_temps")?.as_array()?;
    if temps.len() > 64 || !temps.iter().all(numeric) {
        return None;
    }
    let fans = obj.get("fan_rpms")?.as_object()?;
    if fans.len() > 64
        || !fans
            .iter()
            .all(|(key, rpm)| key.len() <= 64 && numeric(rpm))
    {
        return None;
    }
    let mut out = Map::new();
    for field in ["cpu_max", "cpu_avg", "inlet_temp", "exhaust_temp"] {
        let v = obj.get(field)?;
        if !v.is_null() && !numeric(v) {
            return None;
        }
        out.insert(field.into(), v.clone());
    }
    for field in ["fan_avg", "thermal_headroom_milli"] {
        let v = obj.get(field)?;
        let n = v.as_u64()?;
        if n > if field == "fan_avg" { 100_000 } else { 1000 } {
            return None;
        }
        out.insert(field.into(), v.clone());
    }
    out.insert("node".into(), json!(label));
    out.insert("ts".into(), json!(ts));
    out.insert("tier".into(), json!("T2"));
    out.insert("profile".into(), json!(profile));
    out.insert("cpu_temps".into(), json!(temps));
    out.insert("fan_rpms".into(), json!(fans));
    out.insert("age_seconds".into(), json!(age.max(0)));
    out.insert(
        "status".into(),
        json!(if age < 30 {
            "OK".to_owned()
        } else {
            format!("LAG {age}s")
        }),
    );
    Some(Value::Object(out))
}

pub fn fleet(fleet: &mut SessionFleet, sources: &[(String, usize)]) -> Value {
    let now = unix_now() as i64;
    let mut result = Map::new();
    for label in LABELS {
        let Some((_, index)) = sources.iter().find(|(name, _)| name == label) else {
            result.insert(
                label.into(),
                json!({"node": label, "status": "UNCONFIGURED"}),
            );
            continue;
        };
        let key = format!("citadel/thermal/nodes/{label}/observed");
        let entry = match fleet.call(*index, &[b"GET", key.as_bytes()]) {
            Ok(Reply::Bulk(bytes)) => observation(&bytes, label, now)
                .unwrap_or_else(|| json!({"node": label, "status": "MALFORMED"})),
            // A nil reply is identical for absent and classification/SCI-hidden records.
            Ok(Reply::Nil) => json!({"node": label, "status": "MISSING_OR_DENIED"}),
            Ok(_) => json!({"node": label, "status": "MALFORMED"}),
            Err(error) => {
                let class = api_error(&error).error_class;
                let status = match class.as_str() {
                    "NOPERM" | "NOAUTH" => "DENIED",
                    "DOWN" | "UNREACHABLE" => "UNREACHABLE",
                    _ => "UNAVAILABLE",
                };
                json!({"node": label, "status": status, "error_class": class})
            }
        };
        result.insert(label.into(), entry);
    }
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_and_observations_are_bounded() {
        assert!(validate_sources(&[("t420".into(), 0)], 1).is_ok());
        assert!(validate_sources(&[("t420".into(), 1)], 1).is_err());
        assert!(validate_sources(&[("t420".into(), 0), ("t420".into(), 1)], 2).is_err());
        assert!(validate_sources(&[("unknown".into(), 0)], 1).is_err());
        let sample = json!({"node":"t420","ts":100,"tier":"T2","profile":"balanced",
            "cpu_temps":[55],"cpu_max":55,"cpu_avg":55,"inlet_temp":25,
            "exhaust_temp":null,"fan_rpms":{"Fan1":1200},"fan_avg":1200,
            "thermal_headroom_milli":600});
        let bytes = serde_json::to_vec(&sample).unwrap();
        assert_eq!(observation(&bytes, "t420", 110).unwrap()["status"], "OK");
        assert_eq!(
            observation(&bytes, "t420", 140).unwrap()["status"],
            "LAG 40s"
        );
        assert!(observation(&bytes, "t320", 110).is_none());
        assert!(observation(&bytes, "t420", 100_000).is_none());
        assert!(observation(&bytes, "t420", 94).is_none());
        assert!(observation(&vec![b'X'; MAX_OBSERVATION_BYTES + 1], "t420", 110).is_none());
        let mut malformed = sample.clone();
        malformed["fan_avg"] = json!(-1);
        assert!(observation(&serde_json::to_vec(&malformed).unwrap(), "t420", 110).is_none());
        malformed["fan_avg"] = json!(1200);
        malformed["fan_rpms"] = json!({"Fan1": "hidden payload"});
        assert!(observation(&serde_json::to_vec(&malformed).unwrap(), "t420", 110).is_none());
    }
}
