//! Prometheus-compatible metrics and OpenTelemetry-compatible tracing

use std::sync::Arc;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

// ---- Metrics ----

pub struct Counter {
    name: String,
    value: Mutex<f64>,
}

impl Counter {
    pub fn new(name: &str) -> Self {
        Counter { name: name.to_string(), value: Mutex::new(0.0) }
    }
    pub fn inc(&self, amount: f64) {
        *self.value.lock().unwrap() += amount;
    }
    pub fn value(&self) -> f64 { *self.value.lock().unwrap() }
    /// Returns the same name/value sample shape as the Python counter.
    pub fn collect(&self) -> Vec<(String, f64)> { vec![(self.name.clone(), self.value())] }
    pub fn name(&self) -> &str { &self.name }
}

pub struct Gauge {
    name: String,
    value: Mutex<f64>,
}

impl Gauge {
    pub fn new(name: &str) -> Self {
        Gauge { name: name.to_string(), value: Mutex::new(0.0) }
    }
    pub fn set(&self, v: f64) { *self.value.lock().unwrap() = v; }
    pub fn inc(&self, v: f64) { *self.value.lock().unwrap() += v; }
    pub fn dec(&self, v: f64) { *self.value.lock().unwrap() -= v; }
    pub fn value(&self) -> f64 { *self.value.lock().unwrap() }
    /// Returns the same name/value sample shape as the Python gauge.
    pub fn collect(&self) -> Vec<(String, f64)> { vec![(self.name.clone(), self.value())] }
    pub fn name(&self) -> &str { &self.name }
}

const DEFAULT_BUCKETS: [f64; 11] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];
// shortcut: 4096 boundaries cap per-histogram allocations, raise if larger distributions are needed.
const MAX_BUCKETS: usize = 4096;

struct HistogramState {
    count: u64,
    sum: f64,
    bucket_counts: Vec<u64>,
}

pub struct Histogram {
    name: String,
    buckets: Vec<f64>,
    state: Mutex<HistogramState>,
}

impl Histogram {
    pub fn new(name: &str) -> Self {
        Self::with_buckets(name, DEFAULT_BUCKETS).expect("default bucket bounds are valid")
    }
    pub fn with_buckets(name: &str, buckets: impl AsRef<[f64]>) -> Result<Self, &'static str> {
        let buckets = buckets.as_ref();
        if buckets.is_empty() || buckets.len() > MAX_BUCKETS {
            return Err("histogram must have between 1 and 4096 buckets");
        }
        if buckets.iter().any(|bound| !bound.is_finite())
            || buckets.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("histogram buckets must be finite and strictly increasing");
        }
        Ok(Histogram {
            name: name.to_string(),
            buckets: buckets.to_vec(),
            state: Mutex::new(HistogramState { count: 0, sum: 0.0, bucket_counts: vec![0; buckets.len()] }),
        })
    }
    pub fn buckets(&self) -> &[f64] { &self.buckets }
    pub fn observe(&self, v: f64) {
        let mut state = self.state.lock().unwrap();
        state.count += 1;
        state.sum += v;
        for (count, bound) in state.bucket_counts.iter_mut().zip(&self.buckets) {
            if v <= *bound { *count += 1; }
        }
    }
    pub fn count(&self) -> u64 { self.state.lock().unwrap().count }
    pub fn sum(&self) -> f64 { self.state.lock().unwrap().sum }
    pub fn bucket_counts(&self) -> Vec<u64> { self.state.lock().unwrap().bucket_counts.clone() }
    /// Returns count and sum together from one snapshot, like the Python histogram.
    pub fn collect(&self) -> Vec<(String, f64)> {
        let (count, sum) = self.samples();
        vec![
            (format!("{}_count", self.name), count as f64),
            (format!("{}_sum", self.name), sum),
        ]
    }
    pub fn name(&self) -> &str { &self.name }
    fn samples(&self) -> (u64, f64) {
        let state = self.state.lock().unwrap();
        (state.count, state.sum)
    }
}

enum Metric {
    Counter(Arc<Counter>),
    Gauge(Arc<Gauge>),
    Histogram(Arc<Histogram>),
}

impl Metric {
    fn name(&self) -> &str {
        match self {
            Self::Counter(c) => c.name(),
            Self::Gauge(g) => g.name(),
            Self::Histogram(h) => h.name(),
        }
    }
}

pub struct CollectorRegistry {
    collectors: Mutex<Vec<Metric>>,
}

impl CollectorRegistry {
    pub fn new() -> Self {
        CollectorRegistry { collectors: Mutex::new(Vec::new()) }
    }

    fn register(&self, metric: Metric) {
        let mut collectors = self.collectors.lock().unwrap();
        if let Some(existing) = collectors.iter_mut().find(|c| c.name() == metric.name()) {
            *existing = metric;
        } else {
            collectors.push(metric);
        }
    }
    pub fn register_counter(&self, c: Arc<Counter>) { self.register(Metric::Counter(c)); }
    pub fn register_gauge(&self, g: Arc<Gauge>) { self.register(Metric::Gauge(g)); }
    pub fn register_histogram(&self, h: Arc<Histogram>) { self.register(Metric::Histogram(h)); }
    pub fn unregister(&self, name: &str) {
        self.collectors.lock().unwrap().retain(|c| c.name() != name);
    }
    fn samples(&self) -> Vec<(String, f64, String)> {
        let mut samples = Vec::new();
        for metric in self.collectors.lock().unwrap().iter() {
            match metric {
                Metric::Counter(c) => {
                    let value = c.value();
                    samples.push((c.name().to_string(), value, value.to_string()));
                }
                Metric::Gauge(g) => {
                    let value = g.value();
                    samples.push((g.name().to_string(), value, value.to_string()));
                }
                Metric::Histogram(h) => {
                    let (count, sum) = h.samples();
                    samples.push((format!("{}_count", h.name()), count as f64, count.to_string()));
                    samples.push((format!("{}_sum", h.name()), sum, sum.to_string()));
                }
            }
        }
        samples
    }
    pub fn collect(&self) -> Vec<(String, f64)> {
        self.samples().into_iter().map(|(name, value, _)| (name, value)).collect()
    }
    pub fn get_sample_value(&self, name: &str) -> Option<f64> {
        self.samples().into_iter().find(|(sample, _, _)| sample == name).map(|(_, value, _)| value)
    }
    pub fn export(&self) -> String {
        let mut out = String::new();
        for (name, _, value) in self.samples() {
            out.push_str(&format!("{} {}\n", name, value));
        }
        out
    }
}

static REGISTRY: OnceLock<CollectorRegistry> = OnceLock::new();

/// Returns the process-global registry used by `generate_latest(None)`.
pub fn registry() -> &'static CollectorRegistry {
    REGISTRY.get_or_init(CollectorRegistry::new)
}

/// Exports the global registry, or the explicitly supplied registry, as text.
pub fn generate_latest(selected: Option<&CollectorRegistry>) -> String {
    match selected {
        Some(registry) => registry.export(),
        None => registry().export(),
    }
}

// ---- Tracing ----

// shortcut: 1024 events and 64 attributes per event, raise limits when larger traces are needed.
const MAX_EVENTS: usize = 1024;
const MAX_EVENT_ATTRIBUTES: usize = 64;

struct SpanEvent {
    name: String,
    attributes: Vec<(String, String)>,
    timestamp: u128,
}

pub struct Span {
    pub operation: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub start_ns: u128,
    pub end_ns: Option<u128>,
    pub attributes: Mutex<Vec<(String, String)>>,
    pub status: Mutex<u8>,
    ended_at: Mutex<Option<u128>>,
    events: Mutex<Vec<SpanEvent>>,
}

impl Span {
    pub fn set_attribute(&self, key: &str, value: &str) {
        let mut attributes = self.attributes.lock().unwrap();
        if let Some((_, existing)) = attributes.iter_mut().find(|(name, _)| name == key) {
            *existing = value.to_string();
        } else {
            attributes.push((key.to_string(), value.to_string()));
        }
    }
    /// Records an event with optional string attributes; returns false if a retention limit is reached.
    pub fn add_event(&self, name: &str, attributes: Option<&[(&str, &str)]>) -> bool {
        let attributes = attributes.unwrap_or(&[]);
        if attributes.len() > MAX_EVENT_ATTRIBUTES { return false; }
        let mut events = self.events.lock().unwrap();
        if events.len() >= MAX_EVENTS { return false; }
        let mut fields: Vec<(String, String)> = Vec::with_capacity(attributes.len());
        for &(key, value) in attributes {
            if let Some((_, existing)) = fields.iter_mut().find(|(name, _)| name == key) {
                *existing = value.to_string();
            } else {
                fields.push((key.to_string(), value.to_string()));
            }
        }
        events.push(SpanEvent { name: name.to_string(), attributes: fields, timestamp: now_ns() });
        true
    }
    pub fn set_status(&self, status: u8) {
        *self.status.lock().unwrap() = status;
    }
    pub fn end(&self) {
        let mut end = self.ended_at.lock().unwrap();
        if end.is_none() { *end = Some(now_ns()); }
    }
    pub fn duration_ns(&self) -> u128 {
        self.end_ns.or(*self.ended_at.lock().unwrap())
            .map(|e| e.saturating_sub(self.start_ns)).unwrap_or(0)
    }
}

pub struct Tracer {
    spans: Mutex<Vec<Span>>,
    enabled: Mutex<bool>,
}

impl Tracer {
    pub fn new() -> Self {
        Tracer { spans: Mutex::new(Vec::new()), enabled: Mutex::new(true) }
    }

    pub fn start_span(&self, operation: &str, parent: Option<&Span>) -> Span {
        let now = now_ns();
        Span {
            operation: operation.to_string(),
            trace_id: parent.map(|p| p.trace_id.clone())
                .unwrap_or_else(|| format!("{:032x}", rand_u128())),
            span_id: format!("{:016x}", rand_u64()),
            parent_span_id: parent.map(|p| p.span_id.clone()),
            start_ns: now,
            end_ns: None,
            attributes: Mutex::new(Vec::new()),
            status: Mutex::new(0),
            ended_at: Mutex::new(None),
            events: Mutex::new(Vec::new()),
        }
    }

    pub fn finish_span(&self, mut span: Span) {
        span.end();
        span.end_ns = *span.ended_at.lock().unwrap();
        if *self.enabled.lock().unwrap() { self.spans.lock().unwrap().push(span); }
    }

    /// Runs a fallible closure in one span; errors are recorded and returned unchanged.
    /// Panics are not caught and therefore do not finish the span.
    pub fn trace_result<T, E: std::fmt::Display>(
        &self, operation: &str, f: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let span = self.start_span(operation, None);
        let result = f();
        match &result {
            Ok(_) => span.set_status(0),
            Err(error) => {
                span.set_status(1);
                span.set_attribute("error", &error.to_string());
            }
        }
        self.finish_span(span);
        result
    }

    pub fn export_json(&self) -> String {
        let spans = self.spans.lock().unwrap();
        let mut out = String::from("{\"spans\":[");
        for (i, s) in spans.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(
                "{{\"trace_id\":{},\"span_id\":{},\"parent_span_id\":{},\"operation\":{},\"start_time_ns\":{},\"duration_ns\":{},\"status\":{},\"attributes\":{{",
                json_string(&s.trace_id), json_string(&s.span_id),
                s.parent_span_id.as_ref().map(|id| json_string(id)).unwrap_or_else(|| "null".to_string()),
                json_string(&s.operation), s.start_ns, s.duration_ns(), *s.status.lock().unwrap()
            ));
            for (j, (key, value)) in s.attributes.lock().unwrap().iter().enumerate() {
                if j > 0 { out.push(','); }
                out.push_str(&format!("{}:{}", json_string(key), json_string(value)));
            }
            out.push_str("},\"events\":[");
            for (j, event) in s.events.lock().unwrap().iter().enumerate() {
                if j > 0 { out.push(','); }
                out.push_str(&format!("{{\"name\":{},\"attributes\":{{", json_string(&event.name)));
                for (k, (key, value)) in event.attributes.iter().enumerate() {
                    if k > 0 { out.push(','); }
                    out.push_str(&format!("{}:{}", json_string(key), json_string(value)));
                }
                out.push_str(&format!("}},\"timestamp\":{}}}", event.timestamp));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    pub fn set_enabled(&self, enabled: bool) {
        *self.enabled.lock().unwrap() = enabled;
    }
}

static TRACER: OnceLock<Tracer> = OnceLock::new();

/// Returns the same process-global tracer for every name.
pub fn get_tracer(_name: &str) -> &'static Tracer {
    TRACER.get_or_init(Tracer::new)
}

fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn rand_u128() -> u128 {
    ((rand_u64() as u128) << 64) | rand_u64() as u128
}
fn rand_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    RandomState::new().build_hasher().finish()
}
