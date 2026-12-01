//! The guest's USB speaker (`--audio`, `stela_soc::usb::audio`) served each
//! turn: what macOS played into it since the last turn is taken from the
//! function and handed to the router (`stela_boot_core::guest_audio`),
//! which plays it on a host output or drops it, counted. The boot log says
//! once where the sound goes, names each start and stop of the guest's
//! stream, and gives the counters every report while they move.
//!
//! No host output is made yet: the probe's HD Audio owner refuses to bind
//! a controller (`OriginalUsersUnavailable`, no producer retires the
//! firmware's interrupt users) and the HD Audio driver writes PCM only to a
//! stopped analog stream, so the router drops the frames and says why.
use super::{output, parallel};
use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use stela_boot_core::guest_audio::{self, Router, Stream};
use stela_soc::usb::audio::{CHANNELS, Counters as GuestCounters, RING_FRAMES};

/// Host HD Audio controllers the probe attached, for the line that says
/// why the guest's sound is dropped.
static HDA_CONTROLLERS: AtomicUsize = AtomicUsize::new(0);

/// The probe attached `count` HD Audio controllers.
pub(super) fn hda_controllers(count: usize) {
    HDA_CONTROLLERS.store(count, Ordering::Relaxed);
}

/// The least time between two takes from the speaker, in milliseconds: the
/// function asks for a service once 5 ms arrived.
const TAKE_MILLIS: u64 = 5;

pub(super) struct GuestAudio {
    router: Router,
    stream: Stream,
    /// The corrected count at the last take.
    taken: u64,
    /// What the last report said, to say nothing while nothing moves.
    reported: (guest_audio::Counters, GuestCounters),
    guest: GuestCounters,
    frames: Vec<[i32; CHANNELS]>,
}

impl GuestAudio {
    /// The service of a boot that cabled the speaker.
    pub(super) fn new() -> Self {
        let why = guest_audio::no_output(HDA_CONTROLLERS.load(Ordering::Relaxed));
        let mut audio = Self {
            router: Router::new(Err(why)),
            stream: Stream::default(),
            taken: 0,
            reported: Default::default(),
            guest: GuestCounters::default(),
            frames: vec![[0; CHANNELS]; RING_FRAMES],
        };
        audio.log();
        audio
    }

    fn log(&mut self) {
        for line in self.router.lines() {
            output::arguments(format_args!("{line}"));
        }
    }

    /// Take what the guest played and route it, at most every
    /// [`TAKE_MILLIS`]; `stamp` is the turn's corrected count.
    pub(super) fn serve(&mut self, devices: &parallel::Board, stamp: u64) {
        let millis = super::host::COUNTER_HZ / 1000;
        if stamp.wrapping_sub(self.taken) < millis * TAKE_MILLIS {
            return;
        }
        self.taken = stamp;
        let frames = &mut self.frames;
        let (status, taken) = devices.with(|devices| {
            let status = devices.audio_status();
            (status, devices.audio_take(frames))
        });
        let Some((status, _)) = status else {
            return;
        };
        self.guest = status.counters;
        if let Some(line) = self.stream.observe(status.bits) {
            output::arguments(format_args!("{line}"));
        }
        if status.bits == 0 {
            self.router.idle();
        }
        self.router.play(&self.frames[..taken]);
        self.log();
    }

    /// The counters line, when they moved since the last.
    pub(super) fn report(&mut self) {
        let now = (self.router.counters(), self.guest);
        if now == self.reported {
            return;
        }
        self.reported = now;
        output::arguments(format_args!("{}", self.router.report(&self.guest)));
    }
}
