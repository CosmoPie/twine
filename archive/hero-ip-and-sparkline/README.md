# Archived Features: Hero Traffic Sparkline & External IP Check

Removed from the active Twine build on 2026-12-26 because they added UI clutter without enough day-to-day value.

## Contents
- `ip_check.rs`: Multi-endpoint GeoIP lookup (`ipinfo.io/json` → `ipwho.is` → `api.ip.sb/geoip`) with FakeIP/private-IP rejection and `.no_proxy()` handling in TUN mode. Originally at `crates/twine-core/src/probe/ip_check.rs`.

## Removed UI Components
- `TwineTrafficSparkline` (previously in `apps/desktop/ui/components.slint`), mounted in `apps/desktop/ui/app.slint` (Hero panel) and `apps/desktop/ui/views/connections.slint` (Activity -> Connections header).
- `Check IP` pill button (previously in `apps/desktop/ui/app.slint` below the speed counters).
- `AppData` properties: `traffic-bars`, `ip-check-text`, `ip-check-busy`.
- `Logic` callback: `check-external-ip()`.

## Removed Controller Code
- `UiCommand::CheckExternalIp`, `ip_check_gen`, `SPARKLINE_BARS`, `build_sparkline_bars` in `apps/desktop/src/controller/mod.rs`.
- `clear_ip_check_state()` and `handle_check_external_ip()` in `apps/desktop/src/controller/extras.rs`.
- `data.set_traffic_bars(...)` calls in `apps/desktop/src/controller/connect.rs` and `ui_sync.rs`.
- `logic.on_check_external_ip(...)` binding in `apps/desktop/src/main.rs`.

> Note: `TrafficHistory` and `TrafficSample` remain active in `twine-core` to power live `up_speed`, `down_speed`, `total_up`, and `total_down` counters.

## Reference Snippets

### `TwineTrafficSparkline` (Slint)
```slint
export component TwineTrafficSparkline inherits Rectangle {
    in property <[TrafficBar]> bars;
    in property <length> bar-height: 28px;

    height: root.bar-height;
    background: transparent;
    clip: true;

    HorizontalLayout {
        spacing: 2px;
        alignment: stretch;

        for bar in root.bars : Rectangle {
            horizontal-stretch: 1;
            background: transparent;

            if bar.up-ratio > 0.01 : Rectangle {
                x: 0px;
                width: parent.width;
                height: max(2px, parent.height * clamp(bar.up-ratio, 0.0, 1.0));
                y: parent.height - self.height;
                border-radius: 1.5px;
                background: Theme.text-muted;
                opacity: 0.42;
            }

            if bar.down-ratio > 0.01 : Rectangle {
                x: 0px;
                width: parent.width;
                height: max(2px, parent.height * clamp(bar.down-ratio, 0.0, 1.0));
                y: parent.height - self.height;
                border-radius: 1.5px;
                background: Theme.accent;
                opacity: 0.88;
            }
        }
    }
}
```

### `build_sparkline_bars` (Rust)
```rust
const SPARKLINE_BARS: usize = 40;

fn build_sparkline_bars(history: &TrafficHistory) -> Vec<TrafficBar> {
    let samples: Vec<&TrafficSample> = history.iter().collect();
    let tail_start = samples.len().saturating_sub(SPARKLINE_BARS);
    let tail = &samples[tail_start..];
    let max_rate = tail
        .iter()
        .map(|s| s.down_bytes_per_sec.max(s.up_bytes_per_sec))
        .max()
        .unwrap_or(1)
        .max(1024) as f32;
    let pad = SPARKLINE_BARS.saturating_sub(tail.len());
    let mut bars = Vec::with_capacity(SPARKLINE_BARS);
    for _ in 0..pad {
        bars.push(TrafficBar { down_ratio: 0.0, up_ratio: 0.0 });
    }
    for s in tail {
        bars.push(TrafficBar {
            down_ratio: (s.down_bytes_per_sec as f32 / max_rate).clamp(0.0, 1.0),
            up_ratio: (s.up_bytes_per_sec as f32 / max_rate).clamp(0.0, 1.0),
        });
    }
    bars
}
```
