//! Perceptual 16-stop stepping for native Linux DRM panel backlights
//! (`BACKLIGHT_RAW`, such as `amdgpu_bl0` on eDP OLED panels or
//! `intel_backlight`), driven by ACPI brightness key notifications.

use alloc::{format, string::String};
use core::sync::atomic::AtomicBool;

/// Whether the brightness keys drive the GPU's own Linux backlight
/// (`--panel-backlight`). Off unless given: a panel then keeps ACPI's
/// `_BCM` as before, and no GPU's Linux backlight (nouveau's among them) is
/// read, raised or stepped.
pub static NATIVE: AtomicBool = AtomicBool::new(false);

/// `ACPI_VIDEO_NOTIFY_*` codes (matching `stela_drivers::probe::backlight`).
pub const NOTIFY_CYCLE: u32 = 0x85;
pub const NOTIFY_INC: u32 = 0x86;
pub const NOTIFY_DEC: u32 = 0x87;
pub const NOTIFY_ZERO: u32 = 0x88;
pub const NOTIFY_OFF: u32 = 0x89;

/// 16 perceptual stops in per-mille of `max_brightness` (1.5% ..= 100%).
/// Fine steps at the bottom keep OLED panels controllable indoors without
/// blanking the panel on `NOTIFY_DEC`, while still reaching 100% in 15 taps.
const STOPS_PER_MILLE: [u32; 16] = [
    15, 30, 50, 80, 120, 170, 230, 300, 380, 470, 560, 660, 760, 860, 930, 1000,
];

fn stop_level(max: u32, per_mille: u32) -> u32 {
    if max == 0 {
        return 0;
    }
    let scaled = ((u64::from(max) * u64::from(per_mille) + 500) / 1000) as u32;
    scaled.clamp(1, max)
}

/// The next raw backlight level for `event` given `current` and `max`.
pub fn step(current: u32, max: u32, event: u32) -> u32 {
    if max == 0 {
        return 0;
    }
    let current = current.min(max);
    let levels = STOPS_PER_MILLE.map(|pm| stop_level(max, pm));
    let min = levels[0];
    let above = || levels.iter().copied().find(|&lvl| lvl > current);
    let below = || levels.iter().copied().rev().find(|&lvl| lvl < current);
    match event {
        NOTIFY_INC => above().unwrap_or(max),
        NOTIFY_DEC => below().unwrap_or(min),
        NOTIFY_CYCLE => above().unwrap_or(min),
        NOTIFY_ZERO | NOTIFY_OFF => 0,
        _ => current,
    }
}

/// A GPU driver's own `BACKLIGHT_RAW` device, as [`report`] names it.
#[derive(Clone, Copy, Debug)]
pub struct Raw<'a> {
    /// Its device's name, such as `intel_backlight` or `amdgpu_bl0`.
    pub name: &'a str,
    /// The driver and device that registered it, such as `i915 0000:00:02.0`.
    pub owner: &'a str,
    pub max: u32,
}

/// The boot log's line of a built-in panel's backlight once the display is
/// taken: the GPU driver's device (`raw`), the level it held as the driver
/// started (`started`, before the display was taken) and the level it holds
/// now (`after`), each with its share of the maximum; or that no GPU driver
/// registered one, so ACPI video sets the panel's brightness.
pub fn report(raw: Option<Raw<'_>>, started: Option<u32>, after: u32) -> String {
    let Some(raw) = raw else {
        return String::from(
            "BACKLIGHT none: no GPU driver registered a backlight of its own; the panel keeps \
             what the firmware or ACPI video sets",
        );
    };
    let share = |level: u32| match raw.max {
        0 => String::from("?"),
        max => format!("{}%", u64::from(level.min(max)) * 100 / u64::from(max)),
    };
    let before = match started {
        Some(level) => format!("{level} ({})", share(level)),
        None => String::from("unread"),
    };
    let dark = if after == 0 {
        "; at zero the panel is dark"
    } else if raw.max != 0 && u64::from(after) * 100 < u64::from(raw.max) * 5 {
        "; under 5%, near the lowest"
    } else {
        ""
    };
    format!(
        "BACKLIGHT {} set by {}: before the display {before}, after {after} ({}), max {}{dark}",
        raw.name,
        raw.owner,
        share(after),
        raw.max
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line says which driver owns the backlight and what it did to it,
    /// for a report like Fennec's of the lowest brightness as the GPU
    /// started.
    #[test]
    fn the_line_names_the_driver_and_its_levels_before_and_after() {
        let raw = Raw {
            name: "intel_backlight",
            owner: "i915 0000:00:02.0",
            max: 96000,
        };
        assert_eq!(
            report(Some(raw), Some(48000), 960),
            "BACKLIGHT intel_backlight set by i915 0000:00:02.0: before the display 48000 \
             (50%), after 960 (1%), max 96000; under 5%, near the lowest"
        );
        assert_eq!(
            report(Some(raw), None, 0),
            "BACKLIGHT intel_backlight set by i915 0000:00:02.0: before the display unread, \
             after 0 (0%), max 96000; at zero the panel is dark"
        );
        assert_eq!(
            report(Some(raw), Some(96000), 96000),
            "BACKLIGHT intel_backlight set by i915 0000:00:02.0: before the display 96000 \
             (100%), after 96000 (100%), max 96000"
        );
        assert!(report(None, None, 0).starts_with("BACKLIGHT none: "));
    }

    #[test]
    fn oled_496k_steps_monotonically_down_and_up() {
        let max = 496_000;
        let mut cur = max;
        let mut down = alloc::vec![cur];
        for _ in 0..20 {
            let next = step(cur, max, NOTIFY_DEC);
            if next == cur {
                break;
            }
            assert!(next < cur);
            cur = next;
            down.push(cur);
        }
        assert_eq!(down.len(), 16);
        assert_eq!(*down.last().unwrap(), 7_440);
        // Further DEC stays at the non-zero floor.
        assert_eq!(step(cur, max, NOTIFY_DEC), 7_440);

        let mut up = alloc::vec![cur];
        for _ in 0..20 {
            let next = step(cur, max, NOTIFY_INC);
            if next == cur {
                break;
            }
            assert!(next > cur);
            cur = next;
            up.push(cur);
        }
        assert_eq!(up.len(), 16);
        assert_eq!(*up.last().unwrap(), max);
    }

    #[test]
    fn pwm_255_and_cycle_and_off_work() {
        assert_eq!(step(255, 255, NOTIFY_CYCLE), 4);
        assert_eq!(step(100, 255, NOTIFY_ZERO), 0);
        assert_eq!(step(100, 255, NOTIFY_OFF), 0);
        assert_eq!(step(0, 255, NOTIFY_INC), 4);
        assert_eq!(step(0, 0, NOTIFY_INC), 0);
    }
}
