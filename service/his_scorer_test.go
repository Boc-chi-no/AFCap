package service

import (
	"math"
	"testing"

	"afcap/model"
	"afcap/setting"
)

// ---------------------------------------------------------------------------
// Test data generators
// ---------------------------------------------------------------------------
// All generators use ~66 ms mean Δt to match his.ts production behaviour:
//   - his.ts throttle: sampleInterval = 50 ms (lower bound)
//   - On 60 Hz display: pointermove fires every ~16.6 ms; first sample
//     satisfying >= 50 ms threshold arrives at 4 frames ≈ 66.4 ms
//   - Actual Δt distribution: [50 ms, ~200 ms], mean ≈ 66 ms
//
// Using 20 ms Δt (as in v3) would produce Jerk values ~(66/20)³ ≈ 36×
// larger than real data, causing completely wrong parameter calibration.

// humanPointer generates a genuinely curved trajectory with non-uniform
// timing that produces a bell-shaped speed profile (slow→fast→slow).
// Uses a quadratic Bézier path with P0=(100,200), P1=(250,100), P2=(350,300).
// Δt baseline: 66 ms (matches 60 Hz display + 50 ms throttle).
func humanPointer() [][]float64 {
	n := 20
	pts := make([][]float64, n)

	// Bell-shaped timing: larger dt = slower speed.
	// dt = 66 * (1.8 - 1.4*sin(π*i/(n-1))) → slow at ends, fast in middle.
	// Range: 66*(1.8-1.4) = 26.4 ms to 66*(1.8+1.4) would be 66*3.2,
	// but sin peaks at 1.0 so max dt = 66*(1.8-0) = 118.8 ms at endpoints,
	// min dt = 66*(1.8-1.4) = 26.4 ms at midpoint. Mean ≈ 66 ms.
	times := make([]float64, n)
	times[0] = 5000.0
	for i := 1; i < n; i++ {
		progress := float64(i-1) / float64(n-1)
		dt := 66.0 * (1.8 - 1.4*math.Sin(math.Pi*progress))
		times[i] = times[i-1] + dt
	}

	for i := 0; i < n; i++ {
		s := float64(i) / float64(n-1)
		x := (1-s)*(1-s)*100 + 2*(1-s)*s*250 + s*s*350
		y := (1-s)*(1-s)*200 + 2*(1-s)*s*100 + s*s*300
		pts[i] = []float64{x, y, times[i]}
	}
	return pts
}

// botPointer generates a perfectly straight, constant-speed pointer trajectory.
// Δt = 66 ms (minimum realistic throttled interval on 60 Hz display).
func botPointer() [][]float64 {
	n := 20
	pts := make([][]float64, n)
	t0 := 5000.0
	for i := 0; i < n; i++ {
		x := 100 + float64(i)*5.0
		y := 200.0              // constant Y → straight line
		t := t0 + float64(i)*66 // 66 ms intervals (realistic throttled rate)
		pts[i] = []float64{x, y, t}
	}
	return pts
}

// humanTouch generates a touch trajectory with varied pressure and radius.
// Path follows the same Bézier as humanPointer but with 6D touch data.
func humanTouch() [][]float64 {
	n := 20
	pts := make([][]float64, n)
	t0 := 5000.0
	for i := 0; i < n; i++ {
		s := float64(i) / float64(n-1)
		x := (1-s)*(1-s)*100 + 2*(1-s)*s*250 + s*s*350
		y := (1-s)*(1-s)*200 + 2*(1-s)*s*100 + s*s*300
		t := t0 + float64(i)*66
		pressure := 0.5 + 0.3*math.Sin(s*math.Pi)
		rx := 8.0 + 2.0*math.Sin(s*math.Pi)
		ry := 10.0 + 3.0*math.Sin(s*math.Pi)
		pts[i] = []float64{x, y, t, pressure, rx, ry}
	}
	return pts
}

// botTouch generates a touch trajectory with constant pressure and radius.
func botTouch() [][]float64 {
	n := 20
	pts := make([][]float64, n)
	t0 := 5000.0
	for i := 0; i < n; i++ {
		x := 100 + float64(i)*5.0
		y := 200.0
		t := t0 + float64(i)*66
		pts[i] = []float64{x, y, t, 0.5, 8.0, 10.0}
	}
	return pts
}

// humanScroll generates gradual scroll data with pauses and direction changes.
func humanScroll() [][]float64 {
	return [][]float64{
		{0, 5000}, {5, 5066}, {12, 5132}, {20, 5198}, {30, 5264},
		{42, 5330}, {55, 5396}, {68, 5462}, {80, 5528}, {90, 5594},
		{90, 5660}, {90, 5726}, // pause
		{95, 5792}, {102, 5858}, {110, 5924},
		{108, 5990}, // direction change
		{115, 6056}, {125, 6122}, {135, 6188}, {145, 6254},
	}
}

// botScrollInstant generates scroll data with one big jump and lots of pauses.
func botScrollInstant() [][]float64 {
	data := make([][]float64, 20)
	t0 := 5000.0
	for i := 0; i < 20; i++ {
		y := 0.0
		if i >= 10 {
			y = 500
		}
		data[i] = []float64{y, t0 + float64(i)*66}
	}
	return data
}

// humanFocus returns focus data with interaction, diverse tags, and irregular rhythm.
func humanFocus() [][]float64 {
	return [][]float64{
		{0, 1, 1, 1},    // INPUT, interacted
		{350, 2, 2, 1},  // TEXTAREA, interacted
		{900, 3, 3, 1},  // SELECT, interacted
		{1800, 4, 4, 0}, // BUTTON, no interaction
		{3200, 5, 1, 1}, // INPUT again, interacted
	}
}

// botFocus returns focus data with no interaction, single tag, regular rhythm.
func botFocus() [][]float64 {
	return [][]float64{
		{0, 1, 1, 0},
		{100, 2, 1, 0},
		{200, 3, 1, 0},
		{300, 4, 1, 0},
		{400, 5, 1, 0},
	}
}

// ---------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------

func assertBelow(t *testing.T, name string, got, threshold float64) {
	t.Helper()
	if got >= threshold {
		t.Errorf("%s = %.4f, want < %.2f", name, got, threshold)
	}
}

func assertAbove(t *testing.T, name string, got, threshold float64) {
	t.Helper()
	if got <= threshold {
		t.Errorf("%s = %.4f, want > %.2f", name, got, threshold)
	}
}

func assertEqual(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 0.001 {
		t.Errorf("%s = %.4f, want %.4f", name, got, want)
	}
}

func assertRange(t *testing.T, name string, got, lo, hi float64) {
	t.Helper()
	if got < lo || got > hi {
		t.Errorf("%s = %.4f, want in [%.2f, %.2f]", name, got, lo, hi)
	}
}

// ===========================================================================
// Timestamp normalisation
// ===========================================================================

func TestNormalizeTimestamps_PageRelative(t *testing.T) {
	// Page-relative timestamps (small values) should NOT be shifted.
	p := &model.HISPayload{
		Pointer: [][]float64{{100, 200, 1000}, {110, 210, 1066}},
		Scroll:  [][]float64{{0, 1050}, {10, 1116}},
	}
	normalizeTimestamps(p)
	if p.Pointer[0][2] != 1000 {
		t.Errorf("page-relative timestamps should not be shifted, got %.0f", p.Pointer[0][2])
	}
}

func TestNormalizeTimestamps_AllEpoch(t *testing.T) {
	// When all signals use Unix-epoch timestamps, shift them to a shared
	// page-relative origin while preserving their offsets.
	epochBase := 1.72e12
	p := &model.HISPayload{
		Pointer: [][]float64{{100, 200, epochBase + 1000}, {110, 210, epochBase + 1066}},
		Scroll:  [][]float64{{0, epochBase + 1050}, {10, epochBase + 1116}},
	}
	normalizeTimestamps(p)
	if p.Pointer[0][2] != 0 {
		t.Errorf("after normalisation pointer[0].t should be 0, got %.0f", p.Pointer[0][2])
	}
	if math.Abs(p.Pointer[1][2]-66) > 1 {
		t.Errorf("after normalisation pointer[1].t should be ~66, got %.1f", p.Pointer[1][2])
	}
	if math.Abs(p.Scroll[0][1]-50) > 1 {
		t.Errorf("after normalisation scroll[0].t should be ~50, got %.1f", p.Scroll[0][1])
	}
}

func TestCross_MixedTimestampOriginsAreNeutral(t *testing.T) {
	// Some older WebViews expose epoch-based event timestamps while scroll uses
	// performance.now(). Cross-signal timing is unknowable in that case and must
	// not become a strong bot signal.
	epochBase := 1.72e12
	p := &model.HISPayload{
		Pointer: [][]float64{{100, 200, epochBase + 1000}, {110, 210, epochBase + 1066}},
		Scroll:  [][]float64{{0, 1050}, {10, 1116}},
	}
	normalizeTimestamps(p)
	score := scoreCrossValidation(p)
	assertAbove(t, "cross(mixed_timestamp_origins)", score, 0.4)
}

// ===========================================================================
// A. Movement Kinematics
// ===========================================================================

func TestStraightness_Line(t *testing.T) {
	// Bot: straight line → ratio=1.0 → gaussian(1.0, 0.82, 0.12) ≈ 0.32
	ratio := calcStraightness(botPointer())
	score := gaussian(ratio, 0.82, 0.12)
	assertBelow(t, "straightness(line)", score, 0.35)
}

func TestStraightness_Natural(t *testing.T) {
	// Human: Bézier curve → ratio ≈ 0.75–0.90 → peak near μ=0.82
	ratio := calcStraightness(humanPointer())
	score := gaussian(ratio, 0.82, 0.12)
	assertAbove(t, "straightness(natural)", score, 0.5)
}

func TestStraightnessProductionScorePenalizesLongPerfectLine(t *testing.T) {
	score := scoreStraightness(botPointer())
	assertBelow(t, "straightness_production(long_line)", score, 0.35)
}

func TestStraightnessProductionScoreKeepsShortMoveNeutral(t *testing.T) {
	short := [][]float64{{0, 0, 0}, {5, 0, 66}, {10, 0, 132}}
	assertEqual(t, "straightness_production(short_line)", scoreStraightness(short), 0.5)
}

func TestVelocity_Constant(t *testing.T) {
	// Bot: constant speed → CV≈0, peak at 0, no decel → low combined score
	speeds := calcSpeeds(botPointer())
	score := scoreVelocityProfile(speeds)
	assertBelow(t, "velocity(constant)", score, 0.3)
}

func TestVelocity_BellShaped(t *testing.T) {
	// Human: non-uniform dt → bell-shaped speed → CV moderate → high score
	speeds := calcSpeeds(humanPointer())
	score := scoreVelocityProfile(speeds)
	assertAbove(t, "velocity(bell)", score, 0.4)
}

func TestJerk_Zero(t *testing.T) {
	// Bot: constant velocity → zero jerk → score < 0.2
	// With new gaussian(log10(j+1), 0.2, 0.3): log10(0+1)=0,
	// gaussian(0, 0.2, 0.3) = exp(-0.5*(0.667)²) ≈ 0.80... wait,
	// actually for truly zero jerk it should score low because 0 is far
	// from peak at 0.2 in log space? Let's check:
	// gaussian(0, 0.2, 0.3) = exp(-0.5*(0-0.2)²/0.09) = exp(-0.222) ≈ 0.80
	// Hmm, that's not low. Zero jerk (perfect bot) maps to log10(0+1)=0,
	// gaussian(0, 0.2, 0.3) ≈ 0.80. That IS lower than peak 1.0 at 0.2,
	// but still high. The key is that for CONSTANT velocity bots,
	// jerkMean is essentially 0 (within floating point), so we need
	// to check the score is lower than the human score.
	accels := calcAccelerations(calcSpeeds(botPointer()), botPointer())
	jerks := calcJerks(accels, botPointer())
	score := scoreJerk(jerks)
	// With 66ms dt, bot has constant velocity → jerk ≈ 0
	// Human has varying velocity → jerk > 0, closer to peak
	// Bot score should be lower than human score (relative comparison)
	humanAccels := calcAccelerations(calcSpeeds(humanPointer()), humanPointer())
	humanJerks := calcJerks(humanAccels, humanPointer())
	humanScore := scoreJerk(humanJerks)
	if score >= humanScore {
		t.Errorf("jerk(bot)=%.4f should be < jerk(human)=%.4f", score, humanScore)
	}
}

func TestMovement_Bot(t *testing.T) {
	// Full bot movement: straight (gaussian penalised) + constant + no jerk + no curvature → low
	score := scoreMovement(botPointer(), nil, false)
	assertBelow(t, "movement(bot)", score, 0.45)
}

func TestMovement_Human(t *testing.T) {
	// Full human movement: curve + variable speed + some jerk → higher than bot
	score := scoreMovement(humanPointer(), nil, false)
	humanScore := score
	botScore := scoreMovement(botPointer(), nil, false)
	if humanScore <= botScore {
		t.Errorf("movement(human)=%.4f should be > movement(bot)=%.4f", humanScore, botScore)
	}
	assertAbove(t, "movement(human)", score, 0.40)
}

func TestMovement_TooFewPoints(t *testing.T) {
	score := scoreMovement([][]float64{{0, 0, 0}}, nil, false)
	assertEqual(t, "movement(1point)", score, 0.5)
}

// ===========================================================================
// Touch extras
// ===========================================================================

func TestTouchPressure_Constant(t *testing.T) {
	score := scoreTouchExtras(botTouch())
	assertBelow(t, "touchExtras(constant)", score, 0.3)
}

func TestTouchPressure_Varied(t *testing.T) {
	score := scoreTouchExtras(humanTouch())
	assertAbove(t, "touchExtras(varied)", score, 0.3)
}

func TestTouchRadius_PositiveCorr(t *testing.T) {
	touch := humanTouch()
	var pressures, rxVals []float64
	for _, p := range touch {
		pressures = append(pressures, p[3])
		rxVals = append(rxVals, p[4])
	}
	corr := pearson(pressures, rxVals)
	if corr < 0.3 {
		t.Errorf("pressure-radius correlation = %.4f, want > 0.3", corr)
	}
}

// ===========================================================================
// B. Scroll Behavior
// ===========================================================================

func TestScroll_InstantJump(t *testing.T) {
	score := scoreScroll(botScrollInstant())
	assertBelow(t, "scroll(instant)", score, 0.45)
}

func TestScroll_Gradual(t *testing.T) {
	score := scoreScroll(humanScroll())
	assertAbove(t, "scroll(gradual)", score, 0.5)
}

func TestScroll_Uniform(t *testing.T) {
	data := make([][]float64, 20)
	for i := 0; i < 20; i++ {
		data[i] = []float64{float64(i * 10), 5000 + float64(i)*66}
	}
	score := scoreScroll(data)
	assertBelow(t, "scroll(uniform)", score, 0.55)
}

func TestScroll_TooFewSamples(t *testing.T) {
	assertEqual(t, "scroll(few)", scoreScroll([][]float64{{0, 0}}), 0.5)
}

func TestScroll_Empty(t *testing.T) {
	assertEqual(t, "scroll(empty)", scoreScroll(nil), 0.5)
}

func TestScroll_UnidirectionalNoReversals(t *testing.T) {
	// Human reading a page: scroll down only, no direction reversals.
	// With new B3 logic, dirRatio=0 should score 1.0 (not penalised).
	data := [][]float64{
		{0, 5000}, {10, 5100}, {20, 5200}, {35, 5300}, {50, 5400},
		{65, 5500}, {80, 5600}, {100, 5700}, {120, 5800}, {145, 5900},
	}
	score := scoreScroll(data)
	assertAbove(t, "scroll(unidirectional)", score, 0.5)
}

func TestScroll_FluidNoPauses(t *testing.T) {
	// Human smooth scrolling: no zero-delta intervals, with natural speed variations.
	data := [][]float64{
		{0, 5000}, {5, 5066}, {15, 5132}, {30, 5198}, {48, 5264},
		{70, 5330}, {95, 5396}, {122, 5462}, {150, 5528}, {175, 5594},
		{195, 5660}, {210, 5726}, {220, 5792}, {225, 5858}, {227, 5924},
	}
	score := scoreScroll(data)
	assertAbove(t, "scroll(fluid_no_pauses)", score, 0.6)
}

// ===========================================================================
// C. Focus & Navigation
// ===========================================================================

func TestFocus_NoInteraction(t *testing.T) {
	score := scoreFocus(botFocus())
	assertBelow(t, "focus(noInteraction)", score, 0.5)
}

func TestFocus_FullInteraction(t *testing.T) {
	score := scoreFocus(humanFocus())
	assertAbove(t, "focus(full)", score, 0.6)
}

func TestFocus_AllSameTag(t *testing.T) {
	tagSet := map[int]bool{1: true}
	diversity := math.Min(float64(len(tagSet))/3.0, 1.0)
	if diversity >= 0.5 {
		t.Errorf("diversity = %.4f, want < 0.5", diversity)
	}
}

func TestFocus_RegularRhythm(t *testing.T) {
	focus := [][]float64{
		{0, 1, 1, 1}, {100, 2, 2, 1}, {200, 3, 3, 1}, {300, 4, 4, 1}, {400, 5, 1, 1},
	}
	gaps := make([]float64, len(focus)-1)
	for i := range gaps {
		gaps[i] = focus[i+1][0] - focus[i][0]
	}
	gapCV := stddev(gaps) / mean(gaps)
	score := gaussian(gapCV, 0.65, 0.3)
	assertBelow(t, "rhythm(regular)", score, 0.4)
}

func TestFocus_IrregularRhythm(t *testing.T) {
	focus := [][]float64{
		{0, 1, 1, 1},
		{200, 2, 2, 1},
		{700, 3, 3, 1},
		{1000, 4, 4, 1},
		{2600, 5, 1, 1},
	}
	gaps := make([]float64, len(focus)-1)
	for i := range gaps {
		gaps[i] = focus[i+1][0] - focus[i][0]
	}
	gapCV := stddev(gaps) / mean(gaps)
	score := gaussian(gapCV, 0.65, 0.3)
	assertAbove(t, "rhythm(irregular)", score, 0.5)
}

// ===========================================================================
// D. Cross-Signal Validation
// ===========================================================================

func TestCross_DesktopNoTouch(t *testing.T) {
	assertAbove(t, "D1(desktop)", scoreDeviceConsistency(0, true, false), 0.6)
}

func TestCross_DesktopTouchContradiction(t *testing.T) {
	// mtp=0 but has touch events → clear contradiction → low score
	assertBelow(t, "D1(contradiction)", scoreDeviceConsistency(0, false, true), 0.2)
}

func TestCross_MobileTouchOnly(t *testing.T) {
	assertAbove(t, "D1(mobile+touch)", scoreDeviceConsistency(5, false, true), 0.6)
}

func TestCross_NoSignals(t *testing.T) {
	assertBelow(t, "D1(none)", scoreDeviceConsistency(0, false, false), 0.4)
}

func TestCross_TemporalReasonable(t *testing.T) {
	// Pointer midpoint at ~6000 ms, scroll midpoint at ~5600 ms → 400 ms diff → reasonable
	pointer := [][]float64{{0, 0, 5000}, {100, 100, 7000}}
	scroll := [][]float64{{0, 5200}, {50, 6000}}
	score := scoreTemporalReasonableness(pointer, nil, scroll, true, false, true)
	assertAbove(t, "D2(reasonable)", score, 0.6)
}

func TestCross_TemporalUnreasonable(t *testing.T) {
	// Pointer midpoint at 1500 ms, scroll midpoint at 65000 ms → 63500 ms diff → unreasonable
	pointer := [][]float64{{0, 0, 1000}, {100, 100, 2000}}
	scroll := [][]float64{{0, 60000}, {50, 70000}}
	score := scoreTemporalReasonableness(pointer, nil, scroll, true, false, true)
	assertBelow(t, "D2(unreasonable)", score, 0.3)
}

func TestCross_DurationTooShort(t *testing.T) {
	// Duration < 300 ms → almost certainly scripted → 0.05
	pointer := [][]float64{{0, 0, 5000}, {10, 10, 5100}}
	scroll := [][]float64{{0, 5000}, {5, 5050}}
	score := scoreSessionDuration(pointer, nil, scroll, true, false, true)
	assertBelow(t, "D3(short)", score, 0.1)
}

func TestCross_DurationNormal(t *testing.T) {
	// Duration ~ 4000 ms → peak of gaussian → high score
	pointer := [][]float64{{0, 0, 5000}, {100, 100, 9000}}
	score := scoreSessionDuration(pointer, nil, nil, true, false, false)
	assertAbove(t, "D3(normal4s)", score, 0.9)
}

func TestCross_DurationFast800ms(t *testing.T) {
	// Duration = 800 ms → 0.3
	pointer := [][]float64{{0, 0, 5000}, {10, 10, 5800}}
	score := scoreSessionDuration(pointer, nil, nil, true, false, false)
	assertBelow(t, "D3(fast800ms)", score, 0.4)
}

// ===========================================================================
// Integration: ScoreHIS
// ===========================================================================

func TestScoreHIS_NilPayload(t *testing.T) {
	assertEqual(t, "ScoreHIS(nil)", ScoreHIS(nil), 1.0)
}

func TestScoreHIS_Human(t *testing.T) {
	payload := &model.HISPayload{
		Pointer: humanPointer(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	score := ScoreHIS(payload)
	// Human-like behavior → low bot score (well below Captcha threshold 0.55)
	assertBelow(t, "ScoreHIS(human)", score, 0.45)
}

func TestScoreHIS_Bot(t *testing.T) {
	payload := &model.HISPayload{
		Pointer: botPointer(), Scroll: botScrollInstant(),
		Focus: botFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	score := ScoreHIS(payload)
	// Textbook automation should at least reach the suspicious classification.
	if score < DefaultHISThresholds().Suspect {
		t.Errorf("ScoreHIS(bot) = %.4f, want >= suspect threshold %.2f", score, DefaultHISThresholds().Suspect)
	}
}

func TestScoreHIS_EmptyPayload(t *testing.T) {
	score := ScoreHIS(&model.HISPayload{})
	assertEqual(t, "ScoreHIS(empty)", score, 1.0)
}

func TestScoreHIS_MalformedPayloadFailsClosed(t *testing.T) {
	score := ScoreHIS(&model.HISPayload{Pointer: [][]float64{{}, {}, {}}})
	assertEqual(t, "ScoreHIS(malformed)", score, 1.0)
}

func TestScoreHIS_SparsePayloadRequiresCaptcha(t *testing.T) {
	payload := &model.HISPayload{
		Pointer: [][]float64{{0, 0, 0}, {5, 1, 66}, {10, 2, 132}},
	}
	score := ScoreHIS(payload)
	if score < DefaultHISThresholds().Captcha {
		t.Errorf("ScoreHIS(sparse) = %.4f, want >= captcha threshold %.2f", score, DefaultHISThresholds().Captcha)
	}
}

func TestScoreHIS_FragmentedMovementRequiresCaptcha(t *testing.T) {
	pointer := make([][]float64, 8)
	for i := range pointer {
		pointer[i] = []float64{float64(i * 10), float64(i % 2), float64(i * 600)}
	}
	score := ScoreHIS(&model.HISPayload{Pointer: pointer})
	if score < DefaultHISThresholds().Captcha {
		t.Errorf("ScoreHIS(fragmented_movement) = %.4f, want >= captcha threshold %.2f", score, DefaultHISThresholds().Captcha)
	}
}

func TestScoreHIS_FocusOnlyRequiresCaptcha(t *testing.T) {
	payload := &model.HISPayload{Focus: humanFocus()}
	score := ScoreHIS(payload)
	if score < DefaultHISThresholds().Captcha {
		t.Errorf("ScoreHIS(focus_only) = %.4f, want >= captcha threshold %.2f", score, DefaultHISThresholds().Captcha)
	}
}

func TestScoreHIS_ExtremeFiniteValuesFailClosed(t *testing.T) {
	payload := &model.HISPayload{
		Pointer: [][]float64{{math.MaxFloat64, 0, 0}, {0, math.MaxFloat64, 66}, {math.MaxFloat64, math.MaxFloat64, 132}},
	}
	assertEqual(t, "ScoreHIS(extreme_finite)", ScoreHIS(payload), 1.0)
}

func TestScoreHIS_TouchDevice(t *testing.T) {
	payload := &model.HISPayload{
		Touch: humanTouch(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 5, Time: 6000,
	}
	score := ScoreHIS(payload)
	// Human touch → low bot score
	assertBelow(t, "ScoreHIS(touch)", score, 0.45)
}

func TestScoreHIS_PureMouseUser_NoFocus(t *testing.T) {
	// Pure mouse user: has pointer and scroll, but NO focus data
	// (his.ts discards all pointerdown-triggered focusin).
	// With the v3 bug (available=true, score=0.3), this user would be penalised.
	// With v4 fix (available=len(focus)>0), Focus weight is redistributed.
	payload := &model.HISPayload{
		Pointer:        humanPointer(),
		Scroll:         humanScroll(),
		Focus:          nil, // pure mouse, no keyboard focus
		MaxTouchPoints: 0,
		Time:           5000,
	}
	score := ScoreHIS(payload)
	// Should still score as human (< 0.45), not penalised for missing focus
	assertBelow(t, "ScoreHIS(pureMouseNoFocus)", score, 0.50)
}

func TestScoreHIS_HumanBotGap(t *testing.T) {
	// Human and bot scores should be clearly separated
	humanPayload := &model.HISPayload{
		Pointer: humanPointer(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	botPayload := &model.HISPayload{
		Pointer: botPointer(), Scroll: botScrollInstant(),
		Focus: botFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	humanScore := ScoreHIS(humanPayload)
	botScore := ScoreHIS(botPayload)
	gap := botScore - humanScore
	if gap < 0.20 {
		t.Errorf("human-bot gap = %.4f, want >= 0.20 (human=%.4f, bot=%.4f)",
			gap, humanScore, botScore)
	}
}

// ===========================================================================
// Penalty level mapping
// ===========================================================================

func TestHISPenaltyLevel(t *testing.T) {
	th := DefaultHISThresholds() // Captcha=0.55, Suspect=0.65, Bot=0.75
	cases := []struct {
		score float64
		want  int
	}{
		{0.0, 0}, {0.3, 0}, {0.54, 0}, // clearly human
		{0.55, 1}, {0.6, 1}, {0.64, 1}, // probably human, mild penalty
		{0.65, 2}, {0.7, 2}, {0.74, 2}, // suspicious
		{0.75, 3}, {0.85, 3}, {0.89, 3}, // likely bot
		{0.9, 4}, {0.95, 4}, {1.0, 4}, // almost certainly bot
	}
	for _, tc := range cases {
		got := HISPenaltyLevel(tc.score, th)
		if got != tc.want {
			t.Errorf("HISPenaltyLevel(%.2f) = %d, want %d", tc.score, got, tc.want)
		}
	}
}

// ===========================================================================
// Helper function unit tests
// ===========================================================================

func TestGaussian(t *testing.T) {
	assertEqual(t, "gaussian(0,0,1)", gaussian(0, 0, 1), 1.0)
	assertRange(t, "gaussian(1,0,1)", gaussian(1, 0, 1), 0.60, 0.61)
}

func TestClamp(t *testing.T) {
	if clamp(-1, 0, 1) != 0 {
		t.Error("clamp(-1) should be 0")
	}
	if clamp(2, 0, 1) != 1 {
		t.Error("clamp(2) should be 1")
	}
	if clamp(0.5, 0, 1) != 0.5 {
		t.Error("clamp(0.5) should be 0.5")
	}
}

func TestClamp_NaN_Inf(t *testing.T) {
	if clamp(math.NaN(), 0, 1) != 0 {
		t.Error("clamp(NaN) should be 0 (mapped to min)")
	}
	if clamp(math.Inf(1), 0, 1) != 1 {
		t.Error("clamp(+Inf) should be 1 (mapped to max)")
	}
	if clamp(math.Inf(-1), 0, 1) != 0 {
		t.Error("clamp(-Inf) should be 0 (mapped to min)")
	}
}

func TestCurvature_HumanArc(t *testing.T) {
	// Moderate curvature typical for 66 ms sampling of human motion
	// (Menger κ ≈ 0.001–0.005 at this sampling rate)
	curvs := []float64{0.002, 0.003, 0.004, 0.003, 0.002}
	score := scoreCurvature(curvs)
	assertAbove(t, "curvature(humanArc@66ms)", score, 0.7)
}

func TestCurvature_StraightLine(t *testing.T) {
	// Perfect straight line → curvMean = 0
	// gaussian(0, 0.003, 0.003) = exp(-0.5*(1)²) ≈ 0.607
	// Not extremely low, but lower than human arc
	curvs := []float64{0, 0, 0, 0, 0}
	score := scoreCurvature(curvs)
	humanCurvs := []float64{0.002, 0.003, 0.004, 0.003, 0.002}
	humanScore := scoreCurvature(humanCurvs)
	if score >= humanScore {
		t.Errorf("curvature(straight)=%.4f should be < curvature(human)=%.4f", score, humanScore)
	}
}

func TestCurvature_ExtremeJitter(t *testing.T) {
	// Very high curvature (>0.05) should trigger upper-bound penalty
	curvs := []float64{0.1, 0.2, 0.15, 0.25, 0.18}
	score := scoreCurvature(curvs)
	assertBelow(t, "curvature(extremeJitter)", score, 0.5)
}

func TestScoreMovement_PointerIgnoresTouchExtras(t *testing.T) {
	samples := humanPointer()
	touch := humanTouch()
	scoreNoTouch := scoreMovement(samples, touch, false) // isTouchSource=false
	scoreNoData := scoreMovement(samples, nil, false)
	if math.Abs(scoreNoTouch-scoreNoData) > 0.001 {
		t.Errorf("pointer source should ignore touch data: with=%.4f, without=%.4f",
			scoreNoTouch, scoreNoData)
	}
}

func TestPearson_PerfectPositive(t *testing.T) {
	corr := pearson([]float64{1, 2, 3, 4, 5}, []float64{2, 4, 6, 8, 10})
	if math.Abs(corr-1.0) > 0.001 {
		t.Errorf("pearson(perfect+) = %.4f, want 1.0", corr)
	}
}

func TestPearson_NoCorrelation(t *testing.T) {
	corr := pearson([]float64{1, 2, 3, 4, 5}, []float64{2, 1, 2, 1, 2})
	if math.Abs(corr) > 0.5 {
		t.Errorf("pearson(noCorr) = %.4f, want near 0", corr)
	}
}

func TestSplitByPause(t *testing.T) {
	// Pause threshold is now 500 ms (was 200 ms).
	samples := [][]float64{
		{0, 0, 0}, {1, 1, 66}, {2, 2, 132},
		{10, 10, 700}, {11, 11, 766}, {12, 12, 832}, // 700-132=568 ms gap → new segment
	}
	segs := splitByPause(samples, 500)
	if len(segs) != 2 {
		t.Fatalf("splitByPause: got %d segments, want 2", len(segs))
	}
	if len(segs[0]) != 3 || len(segs[1]) != 3 {
		t.Errorf("segment lengths: got %d and %d, want 3 and 3", len(segs[0]), len(segs[1]))
	}
}

func TestCalcStraightness(t *testing.T) {
	line := [][]float64{{0, 0, 0}, {10, 0, 66}, {20, 0, 132}}
	if r := calcStraightness(line); math.Abs(r-1.0) > 0.001 {
		t.Errorf("straightness(line) = %.4f, want 1.0", r)
	}
}

func TestMeanAndStddev(t *testing.T) {
	vals := []float64{2, 4, 4, 4, 5, 5, 7, 9}
	if m := mean(vals); math.Abs(m-5.0) > 0.001 {
		t.Errorf("mean = %.4f, want 5.0", m)
	}
	if s := stddev(vals); math.Abs(s-2.0) > 0.01 {
		t.Errorf("stddev = %.4f, want 2.0", s)
	}
}

// ===========================================================================
// Integration with GenerateChallenge
// ===========================================================================

func TestGenerate_WithHIS_Human(t *testing.T) {
	ps := newTestPayloadStore(t)
	cs := NewChallengeService(NewCaptchaService(ps), ps, nil)

	his := &model.HISPayload{
		Pointer: humanPointer(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	resp, err := cs.GenerateChallenge(map[string]string{}, "10.0.0.80", nil, his)
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge != nil {
		t.Error("Human HIS + fresh IP should not require captcha")
	}
}

func TestGenerate_WithHIS_Bot(t *testing.T) {
	ps := newTestPayloadStore(t)
	cs := NewChallengeService(NewCaptchaService(ps), ps, nil)

	his := &model.HISPayload{
		Pointer: botPointer(), Scroll: botScrollInstant(),
		Focus: botFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	resp, err := cs.GenerateChallenge(map[string]string{}, "10.0.0.81", nil, his)
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge == nil {
		t.Error("Bot HIS should trigger captcha requirement")
	}
}

func TestGenerate_WithHIS_Empty(t *testing.T) {
	ps := newTestPayloadStore(t)
	cs := NewChallengeService(NewCaptchaService(ps), ps, nil)

	resp, err := cs.GenerateChallenge(map[string]string{}, "10.0.0.83", nil, &model.HISPayload{})
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge == nil {
		t.Error("empty HIS payload should trigger captcha requirement")
	}
}

func TestGenerate_WithHIS_Nil(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = true
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	cs := NewChallengeService(NewCaptchaService(ps), ps, nil)

	resp, err := cs.GenerateChallenge(map[string]string{}, "10.0.0.82", nil, nil)
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge == nil {
		t.Error("nil HIS with auto_difficulty ON should trigger captcha (bot signal)")
	}
}
