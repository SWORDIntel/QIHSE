use qihse_rust::metrics::{generate_latest, get_tracer, registry, CollectorRegistry, Counter, Gauge, Histogram, Tracer};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[test]
fn registry_keeps_registration_order_replaces_and_unregisters_by_name() {
    let registry = CollectorRegistry::new();
    let gauge = Arc::new(Gauge::new("temperature"));
    gauge.set(12.0);
    registry.register_gauge(gauge.clone());
    let counter = Arc::new(Counter::new("requests"));
    counter.inc(3.0);
    registry.register_counter(counter);
    assert_eq!(registry.export(), "temperature 12\nrequests 3\n");
    let replacement = Arc::new(Histogram::new("temperature"));
    replacement.observe(0.25);
    registry.register_histogram(replacement);
    assert_eq!(registry.export(), "temperature_count 1\ntemperature_sum 0.25\nrequests 3\n");
    assert_eq!(registry.get_sample_value("temperature_count"), Some(1.0));
    assert_eq!(registry.get_sample_value("temperature_sum"), Some(0.25));
    assert_eq!(registry.get_sample_value("temperature"), None);
    registry.unregister("temperature");
    registry.unregister("missing");
    assert_eq!(registry.export(), "requests 3\n");
    assert_eq!(registry.get_sample_value("requests"), Some(3.0));
}

#[test]
fn direct_collect_matches_python_metric_samples_and_registry() {
    let registry = CollectorRegistry::new();
    let counter = Arc::new(Counter::new("requests"));
    counter.inc(3.0);
    let gauge = Arc::new(Gauge::new("temperature"));
    gauge.set(-2.5);
    let histogram = Arc::new(Histogram::new("latency"));
    histogram.observe(0.25);
    histogram.observe(0.5);
    assert_eq!(counter.collect(), vec![("requests".into(), 3.0)]);
    assert_eq!(gauge.collect(), vec![("temperature".into(), -2.5)]);
    assert_eq!(histogram.collect(), vec![
        ("latency_count".into(), 2.0), ("latency_sum".into(), 0.75),
    ]);
    registry.register_counter(counter);
    registry.register_gauge(gauge);
    registry.register_histogram(histogram);
    assert_eq!(registry.collect(), vec![
        ("requests".into(), 3.0), ("temperature".into(), -2.5),
        ("latency_count".into(), 2.0), ("latency_sum".into(), 0.75),
    ]);
}

#[test]
fn histogram_buckets_are_cumulative_and_boundaries_inclusive() {
    let h = Histogram::new("latency");
    assert_eq!(h.bucket_counts(), [0; 11]);
    for value in [0.005, 0.25, 10.0, 11.0] { h.observe(value); }
    assert_eq!(h.count(), 4);
    assert!((h.sum() - 21.255).abs() < 1e-12);
    assert_eq!(h.bucket_counts(), [1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3]);
}

#[test]
fn custom_histogram_boundaries_are_inclusive_and_not_exported_as_buckets() {
    let bounds = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0];
    let h = Arc::new(Histogram::with_buckets("size", bounds).expect("valid buckets"));
    assert_eq!(h.buckets(), bounds);
    for value in [1.0, 2.5, 11.0, 12.0] { h.observe(value); }
    assert_eq!(h.bucket_counts(), [1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3]);
    assert_eq!(h.count(), 4);
    assert_eq!(h.sum(), 26.5);
    let registry = CollectorRegistry::new();
    registry.register_histogram(h);
    assert_eq!(registry.collect(), vec![("size_count".into(), 4.0), ("size_sum".into(), 26.5)]);
    assert_eq!(registry.export(), "size_count 4\nsize_sum 26.5\n");
    assert_eq!(registry.get_sample_value("size_bucket"), None);
}

#[test]
fn variable_length_histograms_count_cumulatively_at_inclusive_bounds() {
    let single = Histogram::with_buckets("single", [2.0]).unwrap();
    for value in [2.0, 2.1] { single.observe(value); }
    assert_eq!(single.buckets(), &[2.0]);
    assert_eq!(single.bucket_counts(), vec![1]);
    assert_eq!((single.count(), single.sum()), (2, 4.1));

    let mut bounds = vec![1.0, 2.0, 3.0];
    let three = Histogram::with_buckets("three", &bounds).unwrap();
    bounds[0] = 99.0;
    for value in [1.0, 2.0, 3.0, 4.0] { three.observe(value); }
    assert_eq!(three.buckets(), &[1.0, 2.0, 3.0]);
    assert_eq!(three.bucket_counts(), vec![1, 2, 3]);

    let twelve: Vec<f64> = (1..=12).map(f64::from).collect();
    let many = Histogram::with_buckets("many", twelve.as_slice()).unwrap();
    for value in [1.0, 5.0, 12.0, 13.0] { many.observe(value); }
    assert_eq!(many.buckets(), twelve.as_slice());
    assert_eq!(many.bucket_counts(), vec![1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 3]);
    assert_eq!(many.count(), 4);
    assert_eq!(many.sum(), 31.0);
}

#[test]
fn custom_histogram_rejects_invalid_boundaries() {
    assert!(Histogram::with_buckets("invalid", []).is_err());
    for bounds in [
        vec![1.0, f64::NAN],
        vec![1.0, f64::INFINITY],
        vec![f64::NEG_INFINITY, 1.0],
        vec![1.0, 1.0],
        vec![2.0, 1.0],
    ] {
        assert!(Histogram::with_buckets("invalid", bounds).is_err());
    }
    let oversized: Vec<f64> = (0..4097).map(f64::from).collect();
    assert!(Histogram::with_buckets("invalid", oversized).is_err());
}

#[test]
fn concurrent_histogram_snapshots_keep_cumulative_counts_and_samples_consistent() {
    let histogram = Arc::new(Histogram::with_buckets("concurrent", [1.0, 2.0, 3.0]).unwrap());
    let registry = CollectorRegistry::new();
    registry.register_histogram(histogram.clone());
    let writer = histogram.clone();
    let task = std::thread::spawn(move || {
        for _ in 0..1000 { writer.observe(1.0); }
    });
    for _ in 0..1000 {
        let buckets = histogram.bucket_counts();
        assert_eq!(buckets, vec![buckets[0]; 3]);
        let samples = registry.collect();
        assert_eq!(samples[0].1, samples[1].1);
    }
    task.join().unwrap();
    assert_eq!(histogram.bucket_counts(), vec![1000; 3]);
}

#[test]
fn registry_collect_preserves_sample_order_collision_precedence_and_empty_export() {
    let registry = CollectorRegistry::new();
    assert!(registry.collect().is_empty());
    assert_eq!(registry.export(), "");
    let h = Arc::new(Histogram::new("work"));
    h.observe(0.5);
    registry.register_histogram(h);
    let c = Arc::new(Counter::new("work_count"));
    c.inc(99.0);
    registry.register_counter(c);
    assert_eq!(registry.collect(), vec![
        ("work_count".into(), 1.0), ("work_sum".into(), 0.5),
        ("work_count".into(), 99.0),
    ]);
    assert_eq!(registry.get_sample_value("work_count"), Some(1.0));
    assert_eq!(registry.export(), "work_count 1\nwork_sum 0.5\nwork_count 99\n");
    registry.unregister("work");
    assert_eq!(registry.collect(), vec![("work_count".into(), 99.0)]);
}

#[test]
fn tracing_parent_duration_status_attributes_and_json_escaping() {
    let tracer = Tracer::new();
    let parent = tracer.start_span("root", None);
    let parent_id = parent.span_id.clone();
    let child = tracer.start_span("quoted \" \\ \n \u{0001} 雪", Some(&parent));
    assert_eq!(parent.trace_id.len(), 32);
    assert_eq!(child.span_id.len(), 16);
    assert_eq!(child.trace_id, parent.trace_id);
    assert_eq!(child.parent_span_id.as_deref(), Some(parent.span_id.as_str()));
    assert_eq!(child.duration_ns(), 0);
    child.set_attribute("key\"\\\n", "old");
    child.set_attribute("key\"\\\n", "new\t\u{0000}雪");
    child.set_status(1);
    child.end();
    let duration = child.duration_ns();
    child.end();
    assert_eq!(child.duration_ns(), duration);
    tracer.finish_span(child);
    tracer.finish_span(parent);
    let json = tracer.export_json();
    assert!(json.starts_with("{\"spans\":[{\"trace_id\":"));
    assert!(json.contains("\"operation\":\"quoted \\\" \\\\ \\n \\u0001 雪\""));
    assert!(json.contains("\"attributes\":{\"key\\\"\\\\\\n\":\"new\\t\\u0000雪\"}"));
    assert!(!json.contains("old"));
    assert!(json.contains("\"status\":1"));
    assert!(json.contains(&format!("\"duration_ns\":{}", duration)));
    assert!(json.contains(&format!("\"parent_span_id\":\"{}\"", parent_id)));
    assert!(json.contains("\"parent_span_id\":null"));
    assert!(json.contains("\"events\":[]"));
}

#[test]
fn trace_result_retains_one_span_per_result_and_preserves_error() {
    let tracer = Tracer::new();
    assert_eq!(tracer.export_json(), "{\"spans\":[]}");
    let mut calls = 0;
    let value: Result<usize, Arc<String>> = tracer.trace_result("success", || {
        calls += 1;
        Ok(42)
    });
    assert_eq!(value.unwrap(), 42);
    assert_eq!(calls, 1);
    let error = Arc::new("failed \"task\"".to_string());
    let returned: Result<(), Arc<String>> = tracer.trace_result("failure", || {
        calls += 1;
        Err(error.clone())
    });
    assert!(Arc::ptr_eq(&returned.unwrap_err(), &error));
    assert_eq!(calls, 2);
    let json = tracer.export_json();
    assert_eq!(json.matches("\"operation\":").count(), 2);
    assert!(json.contains("\"operation\":\"success\""));
    assert!(json.contains("\"operation\":\"failure\""));
    assert_eq!(json.matches("\"status\":0").count(), 1);
    assert_eq!(json.matches("\"status\":1").count(), 1);
    assert!(json.contains(r#""attributes":{"error":"failed \"task\""}"#));
    assert_eq!(json.matches("\"duration_ns\":").count(), 2);
}

#[test]
fn trace_result_disabled_runs_closure_without_retaining_span() {
    let tracer = Tracer::new();
    tracer.set_enabled(false);
    let mut calls = 0;
    let result: Result<_, &str> = tracer.trace_result("ignored", || {
        calls += 1;
        Ok(7)
    });
    assert_eq!(result, Ok(7));
    let error: Result<(), &str> = tracer.trace_result("also ignored", || {
        calls += 1;
        Err("same error")
    });
    assert_eq!(error, Err("same error"));
    assert_eq!(calls, 2);
    assert_eq!(tracer.export_json(), "{\"spans\":[]}");
}

#[test]
fn disabled_tracer_does_not_export_finished_spans() {
    let tracer = Tracer::new();
    tracer.set_enabled(false);
    let span = tracer.start_span("ignored", None);
    tracer.finish_span(span);
    assert_eq!(tracer.export_json(), "{\"spans\":[]}");
}

#[test]
fn span_events_export_escaped_strings_in_order_with_nanosecond_timestamps() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let tracer = Tracer::new();
    let span = tracer.start_span("event span", None);
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    assert!(span.add_event("start \" \\ \n \u{0001} 雪", Some(&[
        ("key\"\\\n", "old"), ("key\"\\\n", "new\t\u{0000}雪"),
    ])));
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    assert!(span.add_event("done", None));
    tracer.finish_span(span);
    let json = tracer.export_json();
    let event_prefix = "\"events\":[{\"name\":\"start \\\" \\\\ \\n \\u0001 雪\",\"attributes\":{\"key\\\"\\\\\\n\":\"new\\t\\u0000雪\"},\"timestamp\":";
    let first_timestamp = json.split_once(event_prefix).expect("escaped event").1
        .split_once('}').unwrap().0.parse::<u128>().expect("numeric timestamp");
    assert!((before..=after).contains(&first_timestamp));
    let second_timestamp = json.rsplit_once("\"timestamp\":").unwrap().1
        .split_once('}').unwrap().0.parse::<u128>().expect("numeric timestamp");
    assert!(second_timestamp >= first_timestamp);
    assert!(json.ends_with(&format!(
        "{event_prefix}{first_timestamp}}},{{\"name\":\"done\",\"attributes\":{{}},\"timestamp\":{second_timestamp}}}]}}]}}"
    )));
    assert!(!json.contains("old"));
}

#[test]
fn span_event_retention_rejects_oversized_attributes_and_overflow() {
    let tracer = Tracer::new();
    let span = tracer.start_span("bounded", None);
    let large: Vec<(&str, &str)> = vec![("key", "value"); 65];
    assert!(!span.add_event("too many attributes", Some(&large)));
    for _ in 0..1024 { assert!(span.add_event("retained", None)); }
    assert!(!span.add_event("overflow", None));
    tracer.finish_span(span);
    let json = tracer.export_json();
    assert_eq!(json.matches("\"name\":\"retained\"").count(), 1024);
    assert!(!json.contains("overflow"));
    assert!(!json.contains("too many attributes"));
}

#[test]
fn concurrent_span_events_are_all_exported() {
    let tracer = Tracer::new();
    let span = Arc::new(tracer.start_span("concurrent events", None));
    let tasks: Vec<_> = (0..4).map(|thread| {
        let span = span.clone();
        std::thread::spawn(move || {
            for event in 0..32 {
                assert!(span.add_event(&format!("{thread}-{event}"), None));
            }
        })
    }).collect();
    for task in tasks { task.join().unwrap(); }
    tracer.finish_span(Arc::try_unwrap(span).unwrap_or_else(|_| panic!("span still shared")));
    let json = tracer.export_json();
    assert_eq!(json.matches("\"timestamp\":").count(), 128);
    for thread in 0..4 {
        for event in 0..32 {
            assert!(json.contains(&format!("\"name\":\"{thread}-{event}\"")));
        }
    }
}

#[test]
fn global_registry_identity_default_export_and_explicit_override() {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let name = format!("qihse_global_metrics_parity_{}_{}", std::process::id(), NEXT_ID.fetch_add(1, Ordering::Relaxed));
    let global = registry();
    assert!(std::ptr::eq(global, registry()));
    assert!(std::ptr::eq(global, std::thread::spawn(registry).join().unwrap()));
    let counter = Arc::new(Counter::new(&name));
    counter.inc(7.0);
    global.register_counter(counter);
    let expected = format!("{name} 7\n");
    assert!(generate_latest(None).contains(&expected));
    assert_eq!(global.get_sample_value(&name), Some(7.0));

    let isolated = CollectorRegistry::new();
    assert_eq!(generate_latest(Some(&isolated)), "");
    let isolated_name = format!("{name}_isolated");
    let gauge = Arc::new(Gauge::new(&isolated_name));
    gauge.set(3.0);
    isolated.register_gauge(gauge);
    assert_eq!(generate_latest(Some(&isolated)), format!("{isolated_name} 3\n"));
    assert!(!generate_latest(None).contains(&format!("{isolated_name} 3\n")));
    global.unregister(&name);
    assert!(!generate_latest(None).contains(&expected));
}

#[test]
fn named_tracers_share_one_global_instance() {
    assert!(std::ptr::eq(get_tracer("first"), get_tracer("other")));
    assert!(std::ptr::eq(get_tracer(""), get_tracer("first")));
    let from_thread = std::thread::spawn(|| get_tracer("thread")).join().unwrap();
    assert!(std::ptr::eq(get_tracer("first"), from_thread));
}
