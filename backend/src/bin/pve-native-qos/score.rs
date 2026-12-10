//! One-second QoS score.
//!
//! A new score is 100 points at stage 0. Each [`Score::tick`] is one elapsed
//! second. `used`, `plan`, and `cap` share one unit: megabits per second for a
//! network card, or a fraction of the plan for CPU and disk (plan 1). Usage is
//! clamped into the cap and stored as `f32` in a 600-second window that starts
//! at zero. Every 30th tick the held level becomes the 20th percentile
//! (sorted index 120).

const WINDOW: usize = 600;
const HELD_INDEX: usize = 120;
const REFRESH_EVERY: u64 = 30;
const POINT_MIN: f64 = -20.0;
const POINT_MAX: f64 = 100.0;
/// Full recovery from 0 to 100 takes one day.
const GAIN_PER_SEC: f64 = 100.0 / 86400.0;
/// Enter stages 1, 2, and 3. The runner replaces these from the active rule.
const ENTER: [f64; 3] = [0.0, -10.0, -20.0];
/// Leave stages 1, 2, and 3. Three points of hysteresis above each enter line.
const LEAVE: [f64; 3] = [3.0, -7.0, -17.0];

#[derive(Debug)]
pub struct Score {
    pub points: f64,
    pub stage: u8,
    samples: [f32; WINDOW],
    cursor: usize,
    ticks: u64,
    held: f64,
    enter: [f64; 3],
    leave: [f64; 3],
}

impl Default for Score {
    fn default() -> Self {
        Self {
            points: POINT_MAX,
            stage: 0,
            samples: [0.0f32; WINDOW],
            cursor: 0,
            ticks: 0,
            held: 0.0,
            enter: ENTER,
            leave: LEAVE,
        }
    }
}

impl Score {
    /// Install enter/leave lines and recompute the stage from the current points.
    /// The point balance and the usage window stay as they are.
    pub fn align(&mut self, enter: [f64; 3], leave: [f64; 3]) {
        self.enter = enter;
        self.leave = leave;
        self.stage = next_stage(self.stage, self.points, enter, leave);
    }

    /// Account for one elapsed second. A non-finite sample, a non-positive
    /// share or plan, or a negative cap leaves every field unchanged.
    pub fn tick(&mut self, share: f64, used: f64, plan: f64, cap: f64, network: bool) {
        if !self.points.is_finite() {
            return;
        }
        if !share.is_finite()
            || share <= 0.0
            || !used.is_finite()
            || !plan.is_finite()
            || plan <= 0.0
            || !cap.is_finite()
            || cap < 0.0
        {
            return;
        }

        let used = used.max(0.0).min(cap);
        let stored = used as f32;
        if !stored.is_finite() {
            return;
        }
        let ticks = self.ticks.wrapping_add(1);
        let mut samples = self.samples;
        samples[self.cursor] = stored;
        let held = if ticks % REFRESH_EVERY == 0 {
            percentile_120(&samples)
        } else {
            self.held
        };
        let holding = (used.min(held) - share * plan).max(0.0);
        let cost = (used + 3.0 * holding) / plan / (900.0 * share);
        let pushing = network && cap < plan && used >= 0.8 * cap;
        let gain = if pushing { 0.0 } else { GAIN_PER_SEC };
        if !held.is_finite() || !cost.is_finite() || !gain.is_finite() {
            return;
        }
        let points = (self.points + gain - cost).clamp(POINT_MIN, POINT_MAX);
        if !points.is_finite() {
            return;
        }

        self.samples = samples;
        self.cursor = (self.cursor + 1) % WINDOW;
        self.ticks = ticks;
        self.held = held;
        self.points = points;
        self.stage = next_stage(self.stage, points, self.enter, self.leave);
    }
}

fn percentile_120(samples: &[f32; WINDOW]) -> f64 {
    let mut sorted = *samples;
    f64::from(*sorted.select_nth_unstable_by(HELD_INDEX, f32::total_cmp).1)
}

/// Inclusive, unrounded thresholds. A total that lands on a line takes that line.
fn next_stage(stage: u8, points: f64, enter: [f64; 3], leave: [f64; 3]) -> u8 {
    let mut stage = stage.min(3);
    while (stage as usize) < enter.len() && points <= enter[stage as usize] {
        stage += 1;
    }
    while stage > 0 && points >= leave[(stage - 1) as usize] {
        stage -= 1;
    }
    stage
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_cost(used: f64, held: f64, share: f64, plan: f64) -> f64 {
        let holding = (used.min(held) - share * plan).max(0.0);
        (used + 3.0 * holding) / plan / (900.0 * share)
    }

    /// Cap 0 with the network flag freezes points: cost and gain are both zero.
    fn freeze(score: &mut Score) {
        let before = score.points;
        score.tick(1.0, 0.0, 1.0, 0.0, true);
        assert_eq!(score.points.to_bits(), before.to_bits());
    }

    #[test]
    fn new_score_is_full_and_clear() {
        let score = Score::default();
        assert_eq!(score.points, 100.0);
        assert_eq!(score.stage, 0);
        assert_eq!(percentile_120(&score.samples), 0.0);
    }

    #[test]
    fn percentile_is_sorted_index_120() {
        let zeros = [0.0f32; WINDOW];
        assert_eq!(percentile_120(&zeros), 0.0);

        let mut samples = [0.0f32; WINDOW];
        for (i, slot) in samples.iter_mut().enumerate() {
            *slot = i as f32;
        }
        assert_eq!(percentile_120(&samples), 120.0);

        let mut mostly = [7.0f32; WINDOW];
        for slot in mostly.iter_mut().take(121) {
            *slot = 0.0;
        }
        assert_eq!(percentile_120(&mostly), 0.0);

        let mut just = [7.0f32; WINDOW];
        for slot in just.iter_mut().take(120) {
            *slot = 0.0;
        }
        assert_eq!(percentile_120(&just), 7.0);
    }

    #[test]
    fn idle_stays_at_the_ceiling_and_bad_samples_do_not_move_state() {
        let mut score = Score::default();
        for _ in 0..40 {
            score.tick(1.0, 0.0, 1.0, 1.0, false);
            score.tick(1.0, -3.0, 1.0, 1.0, true);
        }
        assert_eq!(score.points, 100.0);
        assert_eq!(score.stage, 0);

        let mut scored = Score::default();
        scored.tick(0.2, 0.5, 1.0, 1.0, false);
        let points = scored.points.to_bits();
        let stage = scored.stage;
        let bad = [
            (0.0, 0.5, 1.0, 1.0, false),
            (-1.0, 0.5, 1.0, 1.0, false),
            (f64::NAN, 0.5, 1.0, 1.0, false),
            (0.2, f64::NAN, 1.0, 1.0, false),
            (0.2, f64::INFINITY, 1.0, 1.0, true),
            (0.2, 0.5, f64::NEG_INFINITY, 1.0, false),
            (0.2, 0.5, 0.0, 1.0, false),
            (0.2, 0.5, 1.0, -0.01, false),
        ];
        for (share, used, plan, cap, network) in bad {
            scored.tick(share, used, plan, cap, network);
            assert_eq!(scored.points.to_bits(), points);
            assert_eq!(scored.stage, stage);
        }
    }

    #[test]
    fn use_above_cap_matches_use_at_cap() {
        let mut capped = Score::default();
        let mut raw = Score::default();
        capped.tick(0.2, 0.5, 1.0, 0.5, false);
        raw.tick(0.2, 9.0, 1.0, 0.5, false);
        assert_eq!(capped.points.to_bits(), raw.points.to_bits());
        assert!(capped.points < 100.0);
    }

    #[test]
    fn sustained_window_matches_the_cost_schedule() {
        let share = 0.5;
        let mut expected = 100.0;
        let mut held = 0.0;
        for tick in 1..=480 {
            if tick % 30 == 0 {
                let zeros = 600u64.saturating_sub(tick);
                held = if zeros <= 120 { 1.0 } else { 0.0 };
            }
            expected =
                (expected + GAIN_PER_SEC - spec_cost(1.0, held, share, 1.0)).clamp(-20.0, 100.0);
        }

        let mut score = Score::default();
        for i in 1..=480 {
            score.tick(share, 1.0, 1.0, 1.0, false);
            if i % 10 == 0 {
                let bits = score.points.to_bits();
                let stage = score.stage;
                score.tick(0.0, 1.0, 1.0, 1.0, false);
                score.tick(share, f64::NAN, 1.0, 1.0, true);
                score.tick(share, 1.0, 1.0, f64::INFINITY, false);
                assert_eq!(score.points.to_bits(), bits);
                assert_eq!(score.stage, stage);
            }
        }
        assert!((score.points - expected).abs() < 1e-8);
        assert_eq!(score.stage, 0);
    }

    #[test]
    fn old_samples_leave_the_window() {
        let mut score = Score::default();
        for _ in 0..600 {
            score.tick(0.5, 1.0, 1.0, 1.0, false);
        }
        let before = score.points;
        score.tick(0.5, 1.0, 1.0, 1.0, false);
        let large = before - score.points;
        assert!(large > 0.004);

        for _ in 0..200 {
            score.tick(0.5, 0.0, 1.0, 1.0, false);
        }
        let before = score.points;
        score.tick(0.5, 1.0, 1.0, 1.0, false);
        let aged = before - score.points;
        assert!(aged > 0.0);
        assert!(aged < large * 0.5);
    }

    #[test]
    fn network_cap_suppresses_gain_only_while_pressing() {
        let mut pressing = Score::default();
        pressing.points = 50.0;
        pressing.tick(1.0, 0.5, 1.0, 0.625, true);
        let cost = 0.5 / 900.0;
        assert!((pressing.points - (50.0 - cost)).abs() < 1e-12);

        let mut under = Score::default();
        under.points = 50.0;
        let below = 0.5_f64.next_down();
        under.tick(1.0, below, 1.0, 0.625, true);
        let under_cost = below / 900.0;
        assert!((under.points - (50.0 + GAIN_PER_SEC - under_cost)).abs() < 1e-12);

        let mut cpu = Score::default();
        cpu.points = 50.0;
        cpu.tick(1.0, 0.5, 1.0, 0.625, false);
        assert!((cpu.points - (50.0 + GAIN_PER_SEC - cost)).abs() < 1e-12);

        let mut full_cap = Score::default();
        full_cap.tick(1.0, 1.0, 1.0, 1.0, true);
        assert_eq!(full_cap.points, 100.0);

        let mut zero_cap = Score::default();
        zero_cap.points = 40.0;
        zero_cap.tick(1.0, 0.0, 1.0, 0.0, true);
        assert_eq!(zero_cap.points, 40.0);
    }

    #[test]
    fn stage_lines_are_inclusive_and_hysteretic() {
        let cases = [
            (0.0, 0, 1),
            (0.0_f64.next_up(), 0, 0),
            (-10.0, 1, 2),
            ((-10.0_f64).next_up(), 1, 1),
            (-20.0, 2, 3),
            ((-20.0_f64).next_up(), 2, 2),
            (-20.0, 0, 3),
            (3.0, 1, 0),
            (3.0_f64.next_down(), 1, 1),
            (-7.0, 2, 1),
            ((-7.0_f64).next_down(), 2, 2),
            (-17.0, 3, 2),
            ((-17.0_f64).next_down(), 3, 3),
            (3.0, 3, 0),
            (-7.0, 3, 1),
            (1.0, 1, 1),
            (-9.0, 2, 2),
            (-18.0, 3, 3),
            (-15.0, 3, 2),
            (-15.0, 1, 2),
            (2.0, 0, 0),
            (100.0, 2, 0),
        ];
        for (points, stage, expect) in cases {
            let mut score = Score::default();
            score.points = points;
            score.stage = stage;
            freeze(&mut score);
            assert_eq!(score.stage, expect, "points={points} from stage {stage}");
        }
    }

    #[test]
    fn one_heavy_second_floors_at_stage_three() {
        let mut score = Score::default();
        score.tick(1.0, 1.0e9, 1.0, 1.0e9, false);
        assert_eq!(score.points, -20.0);
        assert_eq!(score.stage, 3);
    }

    /// Same arithmetic and f32 window as the resource rules, including a plan change.
    #[test]
    fn actual_units_match_across_the_eighty_percent_boundary_and_a_plan_change() {
        struct Reference {
            points: f64,
            step: u8,
            held: f64,
            readings: [f32; WINDOW],
            seconds: usize,
        }
        impl Reference {
            fn new() -> Self {
                Self {
                    points: 100.0,
                    step: 0,
                    held: 0.0,
                    readings: [0.0; WINDOW],
                    seconds: 0,
                }
            }
            fn tick(&mut self, share: f64, used: f64, plan: f64, cap: f64, network: bool) {
                let used = used.max(0.0).min(cap);
                self.readings[self.seconds % WINDOW] = used as f32;
                self.seconds += 1;
                if self.seconds % 30 == 0 {
                    let mut sorted = self.readings;
                    self.held =
                        f64::from(*sorted.select_nth_unstable_by(HELD_INDEX, f32::total_cmp).1);
                }
                let holding = (used.min(self.held) - share * plan).max(0.0);
                let cost = (used + 3.0 * holding) / plan / (900.0 * share);
                let pushing = network && cap < plan && used >= 0.8 * cap;
                let gain = if pushing { 0.0 } else { GAIN_PER_SEC };
                self.points = (self.points + gain - cost).clamp(-20.0, 100.0);
                self.step = next_stage(self.step, self.points, ENTER, LEAVE);
            }
        }
        let shape = |tick: usize| match tick {
            0..10_000 => 1.0,
            20_000..40_000 => {
                if tick % 900 < 650 {
                    0.73
                } else {
                    0.02
                }
            }
            _ => 0.0,
        };
        for plan in [100.0, 2048.0] {
            let limits = [1.0, 0.4, 0.1, 0.025];
            let mut theirs = Reference::new();
            let mut ours = Score::default();
            let mut max_diff = 0.0_f64;
            for tick in 0..86_400 {
                let ratio = shape(tick);
                let (used, active, cap) = if tick < 50_000 {
                    (ratio * plan, plan, plan * limits[usize::from(theirs.step)])
                } else {
                    (
                        ratio * plan,
                        plan * 2.0,
                        plan * 2.0 * limits[usize::from(theirs.step)],
                    )
                };
                theirs.tick(0.04, used, active, cap, true);
                ours.tick(0.04, used, active, cap, true);
                assert_eq!(
                    ours.stage, theirs.step,
                    "network stage at {tick} for plan {plan}"
                );
                max_diff = max_diff.max((theirs.points - ours.points).abs());
            }
            assert!(
                max_diff < 0.0005,
                "network plan {plan} differs by {max_diff} points"
            );
        }
        for (share, limits) in [(0.2, [1.0, 0.8, 0.4, 0.2]), (0.1, [1.0, 0.4, 0.2, 0.1])] {
            let mut theirs = Reference::new();
            let mut ours = Score::default();
            let mut max_diff = 0.0_f64;
            for tick in 0..86_400 {
                let cap = limits[usize::from(theirs.step)];
                let load = shape(tick);
                theirs.tick(share, load, 1.0, cap, false);
                ours.tick(share, load, 1.0, cap, false);
                assert_eq!(ours.stage, theirs.step, "stage at {tick} share {share}");
                max_diff = max_diff.max((theirs.points - ours.points).abs());
            }
            assert!(
                max_diff < 0.0005,
                "share {share} differs by {max_diff} points"
            );
        }
    }
}
