package service

import (
	"afcap/log"
	"afcap/model"
	"math"
)

// ===========================================================================
// HIS (Human Interaction Signature) Scorer  — v4
//
// Evaluates behavioural biometrics from the ALTCHA HIS payload to produce
// a score in [0, 1] where higher means more bot-like.
//
// Key calibration baseline: his.ts uses a 50 ms throttle (sampleInterval=50).
// On a 60 Hz display, the actual Δt between successive samples clusters
// around 66 ms (4 frames) or 83 ms (5 frames), NOT a fixed 50 ms.
// All absolute-magnitude parameters (Jerk, Curvature) are calibrated to
// this ~66 ms mean interval.
//
// Architecture (weights redistribute dynamically when data is missing):
//
//   A. Movement Kinematics      0.40  — pointer/touch trajectory analysis
//   B. Scroll Behavior          0.25  — scroll gradualness & rhythm
//   C. Focus & Navigation       0.20  — DOM focus interaction patterns
//                                       available only when focus data exists
//   D. Cross-Signal Validation  0.15  — device consistency & temporal checks
// ===========================================================================

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

// ValidHISPayload verifies the fixed ALTCHA sample schema and request-size bounds.
// It is also used at the HTTP boundary so malformed rows cannot
// reach helpers that index fixed ALTCHA sample fields.
func ValidHISPayload(payload *model.HISPayload) bool {
	if payload == nil {
		return true
	}
	if payload.MaxTouchPoints < 0 {
		return false
	}

	const (
		maxSamplesPerSignal = 5000
		maxTotalSamples     = 10000
		// Keeps squared coordinate math far below float64 overflow while allowing epoch milliseconds.
		maxAbsSampleValue = 1e15
	)
	signals := []struct {
		rows       [][]float64
		dimensions int
	}{
		{payload.Focus, 4},
		{payload.Pointer, 3},
		{payload.Scroll, 2},
		{payload.Touch, 6},
	}

	total := 0
	for _, signal := range signals {
		if len(signal.rows) > maxSamplesPerSignal {
			return false
		}
		total += len(signal.rows)
		for _, sample := range signal.rows {
			if len(sample) != signal.dimensions {
				return false
			}
			for _, value := range sample {
				if math.IsNaN(value) || math.IsInf(value, 0) || math.Abs(value) > maxAbsSampleValue {
					return false
				}
			}
		}
	}
	return total <= maxTotalSamples
}

// ScoreHIS evaluates the HIS payload and returns a bot-risk score.
// Higher means more bot-like. A nil payload returns 1.0 (maximum suspicion).
func ScoreHIS(payload *model.HISPayload) float64 {
	if payload == nil {
		log.DebugPrint("HIS Evaluation failed: payload is nil")
		return 1.0
	}
	if !ValidHISPayload(payload) {
		log.DebugPrint("HIS Evaluation failed: payload schema is invalid")
		return 1.0
	}
	if hisSampleCount(payload) == 0 {
		log.DebugPrint("HIS Evaluation failed: payload has no behavior samples")
		return 1.0
	}

	// Normalise timestamps before any cross-signal comparison.
	// Some older mobile WebViews emit Unix-epoch ms via e.timeStamp while
	// performance.now() returns page-relative ms; mixing them breaks D2/D3.
	normalizeTimestamps(payload)

	hasPointer := len(payload.Pointer) > 0
	hasTouch := len(payload.Touch) > 0

	// Primary movement source: prefer pointer, fall back to touch.
	var movementSamples [][]float64
	if hasPointer {
		movementSamples = payload.Pointer
	} else if hasTouch {
		movementSamples = payload.Touch
	}

	type dim struct {
		score     float64
		weight    float64
		available bool
	}

	dimensions := []dim{
		// A: always available when any movement exists
		{scoreMovement(movementSamples, payload.Touch, !hasPointer && hasTouch), 0.40, hasPointer || hasTouch},
		// B: available when ≥ 2 scroll samples exist
		{scoreScroll(payload.Scroll), 0.25, len(payload.Scroll) >= 2},
		// C: available ONLY when focus data exists.
		//    his.ts discards all pointerdown-triggered focusin events, so
		//    pure-mouse users produce an empty focus array — that is normal
		//    behaviour and must not be penalised.
		{scoreFocus(payload.Focus), 0.20, len(payload.Focus) > 0},
		// D: always available (uses whatever signals exist)
		{scoreCrossValidation(payload), 0.15, true},
	}

	totalWeight := 0.0
	weightedSum := 0.0
	for _, d := range dimensions {
		if d.available {
			totalWeight += d.weight
			weightedSum += d.score * d.weight
		}
	}

	log.DebugPrint("HIS Payload stats: Pointer=%d, Touch=%d, Scroll=%d, Focus=%d, MaxTouchPoints=%d",
		len(payload.Pointer), len(payload.Touch), len(payload.Scroll), len(payload.Focus), payload.MaxTouchPoints)
	log.DebugPrint("HIS Dimensions: A(Movement)=%.4f (avail=%v), B(Scroll)=%.4f (avail=%v), C(Focus)=%.4f (avail=%v), D(CrossVal)=%.4f (avail=%v)",
		dimensions[0].score, dimensions[0].available,
		dimensions[1].score, dimensions[1].available,
		dimensions[2].score, dimensions[2].available,
		dimensions[3].score, dimensions[3].available)

	if totalWeight == 0 {
		log.DebugPrint("HIS Evaluation: totalWeight is 0 -> returning 1.0")
		return 1.0
	}
	// Missing optional dimensions are normal, but very sparse evidence is not as
	// trustworthy as a complete trajectory. Scale human-likeness by an evidence
	// coverage factor while allowing sufficiently rich movement or scroll to
	// establish full coverage.
	coverage := scoreEvidenceCoverage(payload)
	humanScore := weightedSum / totalWeight
	humanScore *= 0.4 + 0.6*coverage
	if math.IsNaN(humanScore) || math.IsInf(humanScore, 0) {
		log.DebugPrint("HIS Evaluation failed: score is not finite")
		return 1.0
	}

	// Invert: internal scores are "higher = more human", output is "higher = more bot".
	finalScore := clamp(1.0-humanScore, 0, 1)
	log.DebugPrint("HIS Final Score: %.4f (weightedSum=%.4f, totalWeight=%.2f, coverage=%.4f)", finalScore, weightedSum, totalWeight, coverage)
	return finalScore
}

func hisSampleCount(payload *model.HISPayload) int {
	return len(payload.Focus) + len(payload.Pointer) + len(payload.Scroll) + len(payload.Touch)
}

// longestContinuousMovement returns the largest positive-time trajectory that
// survives the same 500 ms pause boundary used by movement scoring.
func longestContinuousMovement(samples [][]float64) int {
	if len(samples) == 0 {
		return 0
	}
	longest := 1
	current := 1
	for i := 1; i < len(samples); i++ {
		dt := samples[i][2] - samples[i-1][2]
		if dt > 0 && dt <= 500 {
			current++
		} else {
			current = 1
		}
		if current > longest {
			longest = current
		}
	}
	return longest
}

// scoreEvidenceCoverage returns how much evidence is available for a reliable
// behavioral score. Rich movement or scroll evidence is sufficient on its own;
// focus can only supplement those primary signals because it is easy to spoof.
func scoreEvidenceCoverage(payload *model.HISPayload) float64 {
	movementSamples := longestContinuousMovement(payload.Pointer)
	if touchSamples := longestContinuousMovement(payload.Touch); touchSamples > movementSamples {
		movementSamples = touchSamples
	}
	movementCoverage := math.Min(float64(movementSamples)/8.0, 1.0)
	scrollCoverage := math.Min(float64(len(payload.Scroll))/4.0, 1.0)
	primaryCoverage := math.Max(movementCoverage, scrollCoverage)

	// Focus events are useful supporting evidence but are trivial to synthesize, so
	// they cannot establish full coverage without movement or scroll evidence.
	focusSupplement := math.Min(float64(len(payload.Focus))/4.0, 1.0) * 0.25
	return math.Min(primaryCoverage+focusSupplement, 1.0)
}

// ---------------------------------------------------------------------------
// Timestamp normalisation
// ---------------------------------------------------------------------------

// normalizeTimestamps converts a coherent Unix-epoch payload to page-relative
// timestamps. Truly mixed origins cannot be aligned without timeOrigin and are
// handled as incomparable, neutral evidence by cross-signal scoring.
//
// his.ts uses e.timeStamp || performance.now() for pointer/touch and
// performance.now() for scroll.  On most browsers these are equivalent
// (both return page-relative DOMHighResTimeStamp), but some older Android
// WebViews return Unix epoch ms from e.timeStamp while performance.now()
// remains page-relative.  Mixing the two makes cross-signal Δt values
// ~1.7 × 10¹² ms, which breaks session-duration and temporal-alignment
// scoring entirely.
//
// Heuristic: if the global minimum timestamp across all signals exceeds
// 1e10 ms (year 2286 in page-relative time — clearly impossible), treat
// all timestamps as Unix epoch and subtract the global minimum so every
// signal starts near 0.
func normalizeTimestamps(p *model.HISPayload) {
	minT := math.MaxFloat64
	found := false

	inspect := func(rows [][]float64, tIdx int) {
		for _, row := range rows {
			if len(row) > tIdx {
				if row[tIdx] < minT {
					minT = row[tIdx]
					found = true
				}
			}
		}
	}
	inspect(p.Pointer, 2)
	inspect(p.Touch, 2)
	inspect(p.Scroll, 1)

	if !found || minT <= 1e10 {
		return // timestamps look page-relative, nothing to do
	}

	// Shift all timestamps by -minT
	shift := func(rows [][]float64, tIdx int) {
		for i := range rows {
			if len(rows[i]) > tIdx {
				rows[i][tIdx] -= minT
			}
		}
	}
	shift(p.Pointer, 2)
	shift(p.Touch, 2)
	shift(p.Scroll, 1)
}

// ---------------------------------------------------------------------------
// Penalty level mapping
// ---------------------------------------------------------------------------

// HISScoreThresholds holds the configurable HIS score thresholds.
type HISScoreThresholds struct {
	Captcha float64 // score >= this → require captcha (default 0.55)
	Suspect float64 // score >= this → SUSPICIOUS classification (default 0.65)
	Bot     float64 // score >= this → BOT classification (default 0.75)
}

// DefaultHISThresholds returns the default threshold values.
func DefaultHISThresholds() HISScoreThresholds {
	return HISScoreThresholds{Captcha: 0.55, Suspect: 0.65, Bot: 0.75}
}

// HISPenaltyLevel maps a bot-risk score to a difficulty penalty level (0-4).
// Higher score = more bot-like = higher penalty.
func HISPenaltyLevel(score float64, th HISScoreThresholds) int {
	switch {
	case score < th.Captcha:
		return 0 // clearly human
	case score < th.Suspect:
		return 1 // probably human, mild penalty
	case score < th.Bot:
		return 2 // suspicious
	case score < 0.9:
		return 3 // likely bot
	default:
		return 4 // almost certainly bot
	}
}

// ===========================================================================
// A. Movement Kinematics (weight 0.40)
// ===========================================================================

// scoreMovement evaluates pointer/touch kinematics.
// touchRaw is the raw touch data (may be nil); when present AND the primary
// movement source IS touch (isTouchSource=true), pressure/radius features are
// blended in.  When the movement source is pointer, touch extras are ignored.
func scoreMovement(samples [][]float64, touchRaw [][]float64, isTouchSource bool) float64 {
	if len(samples) < 3 {
		return 0.5
	}

	// Pause threshold raised from 200 ms to 500 ms.
	// At 50 ms throttle on a 60 Hz display, the actual Δt is ~66 ms.
	// A 200 ms gap only requires missing 3–4 samples; normal human micro-
	// pauses (glancing away, repositioning hand) span 300–800 ms.
	// Using 500 ms avoids splitting genuine movement segments into tiny
	// fragments (< 2 points) that would be discarded and lose information.
	segments := splitByPause(samples, 500)
	var segScores []float64
	var segLengths []int

	for i, segment := range segments {
		// Drop threshold lowered from < 3 to < 2: a 2-point segment can
		// still contribute straightness and speed information.
		if len(segment) < 2 {
			continue
		}

		// A1. Straightness Ratio. Long trajectories use a two-sided curve so
		// both excessive winding and mechanically perfect lines are penalized.
		// Short trajectories remain neutral because real clicks and swipes can be
		// nearly straight at this sampling rate.
		ratio := calcStraightness(segment)
		s1 := scoreStraightness(segment)

		// A2. Velocity Profile (speed CV + peak position + deceleration)
		speeds := calcSpeeds(segment)
		if len(speeds) < 2 {
			// Single-step segment: use s1 only with neutral s2–s4.
			segScore := s1*0.30 + 0.5*0.30 + 0.5*0.20 + 0.5*0.20
			log.DebugPrint("  HIS Movement Segment %d (len=%d, single-step): score=%.4f [s1=%.4f (ratio=%.4f), s2=0.5000, s3=0.5000, s4=0.5000]",
				i, len(segment), segScore, s1, ratio)
			segScores = append(segScores, segScore)
			segLengths = append(segLengths, len(segment))
			continue
		}
		s2 := scoreVelocityProfile(speeds)

		// A3. Jerk (log-scaled mean jerk magnitude)
		accels := calcAccelerations(speeds, segment)
		jerks := calcJerks(accels, segment)
		jerkMean := mean(jerks)
		s3 := scoreJerk(jerks)

		// A4. Curvature (Menger discrete curvature)
		curvs := calcCurvatures(segment)
		curvMean := mean(curvs)
		s4 := scoreCurvature(curvs)

		segScore := s1*0.30 + s2*0.30 + s3*0.20 + s4*0.20
		log.DebugPrint("  HIS Movement Segment %d (len=%d): score=%.4f [s1=%.4f (ratio=%.4f), s2=%.4f, s3=%.4f (jerkMean=%.6f), s4=%.4f (curvMean=%.6f)]",
			i, len(segment), segScore, s1, ratio, s2, s3, jerkMean, s4, curvMean)

		segScores = append(segScores, segScore)
		segLengths = append(segLengths, len(segment))
	}

	if len(segScores) == 0 {
		return 0.5
	}

	movementScore := weightedAvg(segScores, segLengths)

	// Touch devices: blend kinematics with pressure / radius features.
	// Only blend when the movement source IS touch (not pointer).
	if isTouchSource && len(touchRaw) >= 3 {
		touchScore := scoreTouchExtras(touchRaw)
		movementScore = movementScore*0.55 + touchScore*0.45
	}

	return movementScore
}

// scoreVelocityProfile evaluates three sub-features of the speed curve.
//
//	(a) Speed CV         — coefficient of variation of speeds
//	(b) Peak position     — bell-shaped velocity profile (Flash & Hogan 1985)
//	(c) Deceleration ratio — Fitts' law: deceleration near target
//
// These are all dimensionless ratios and are NOT sensitive to the absolute
// sampling rate.
func scoreVelocityProfile(speeds []float64) float64 {
	// (a) Speed CV
	speedMean := mean(speeds)
	if speedMean <= 0 {
		return 0.5
	}
	speedCV := stddev(speeds) / speedMean
	// CV < 0.2 (匀速) is bot-like and penalized. CV >= 0.2 is normal human.
	var sCV float64
	if speedCV < 0.2 {
		sCV = speedCV / 0.2
	} else {
		// Wide gaussian centered at 0.8, allowing up to 1.6+ at high scores
		sCV = gaussian(speedCV, 0.8, 0.8)
	}

	// (b) Peak position
	// Widen sigma to 0.25 (was 0.15) to accept peak locations closer to ends for short swipes
	peakIdx := 0
	for i, v := range speeds {
		if v > speeds[peakIdx] {
			peakIdx = i
		}
	}
	peakPos := float64(peakIdx) / float64(len(speeds))
	sPeak := gaussian(peakPos, 0.45, 0.25)

	// (c) Deceleration ratio
	// Widen sigma to 0.35 (was 0.20) because deceleration might not occur on short clicks
	sDecel := 0.5 // neutral default
	if peakIdx < len(speeds)-1 {
		later := speeds[peakIdx+1:]
		if len(later) > 0 {
			laterMean := mean(later)
			if speeds[peakIdx] > 0 {
				decelRatio := laterMean / speeds[peakIdx]
				sDecel = gaussian(decelRatio, 0.5, 0.35)
			}
		}
	}

	return sCV*0.35 + sPeak*0.35 + sDecel*0.30
}

// scoreJerk evaluates mean jerk (rate-of-change of acceleration).
//
// Calibrated for actual his.ts output: at ~66 ms mean Δt (50 ms throttle
// on 60 Hz display), Jerk ∝ 1/Δt³ is ~29× smaller than at 20 ms.
// Human typical jerkMean at 66 ms Δt: ~0.00005 – 0.001.
// log10(0.00005+1) ≈ 0.000022, log10(0.001+1) ≈ 0.000434.
// Peak of gaussian set to μ=0.2 (≈ jerkMean of 0.000585 at 66 ms Δt).
//
// The lower hard-coded threshold (< 0.001 → 0.1) is REMOVED: at 66 ms Δt,
// it would classify almost all real human smooth movements as bots.
// Only the extreme upper bound (teleport / noise injection) is kept.
func scoreJerk(jerks []float64) float64 {
	if len(jerks) == 0 {
		return 0.5
	}
	jerkMean := mean(jerks)
	// Lower-bound check to catch perfectly constant-velocity mechanical bots (jerkMean = 0)
	// Humans always exhibit micro-tremors with jerkMean > 1e-5 (0.00001) under 50ms sampling
	if jerkMean < 0.000001 {
		return 0.1
	}
	if jerkMean > 500 {
		return 0.1 // teleport / injected noise → bot
	}
	return gaussian(math.Log10(jerkMean+1), 0.2, 0.3)
}

// scoreCurvature evaluates mean discrete curvature.
//
// Calibrated for actual his.ts output: at ~66 ms Δt, three consecutive
// samples span ~132 ms; human natural arcs look nearly linear at this
// resolution, so curvMean typically falls in [0.0005, 0.008].
//
// CHANGE FROM v3: switched from inverted gaussian (1 - gaussian(c, 0, σ))
// to a positive gaussian centred at the human-typical range.
//
//	σ_old = 0.02 → gaussian(0.003, 0, 0.02) = 0.9978 → base = 0.002 (near 0!)
//	σ_new = 0.003, μ = 0.003 → gaussian(0.003, 0.003, 0.003) = 1.0
//
// Upper-bound penalty retained but threshold lowered to 0.05 (was 0.1).
func scoreCurvature(curvatures []float64) float64 {
	if len(curvatures) == 0 {
		return 0.5
	}
	curvMean := mean(curvatures)

	// Inverted gaussian centered at 0 with narrower sigma=0.0015:
	// - curvMean=0 (bot straight line) -> base = 1.0 - 1.0 = 0.0
	// - curvMean=0.003 (very shallow human curve) -> base = 1.0 - 0.175 = 0.825
	// - curvMean=0.005+ (normal human curve) -> base = 1.0 - 0.004 = 0.996
	base := 1.0 - gaussian(curvMean, 0, 0.0015)

	// Upper-bound penalty: high curvature indicates erratic jitter / noise.
	if curvMean > 0.05 {
		return clamp(base*(0.05/curvMean), 0, 1)
	}
	return base
}

// ---------------------------------------------------------------------------
// Touch extras: pressure variation, area variation, pressure–radius corr
// ---------------------------------------------------------------------------

// scoreTouchExtras evaluates pressure, contact-area, and their correlation.
// Returns a [0, 1] score that is blended with the movement score externally.
func scoreTouchExtras(touch [][]float64) float64 {
	if len(touch) < 3 {
		return 0.5
	}

	// --- (a) Pressure variation ---
	var pressures []float64
	for _, t := range touch {
		if len(t) >= 6 && t[3] > 0 {
			pressures = append(pressures, t[3])
		}
	}
	pressureScore := 0.1
	if len(pressures) >= 2 {
		pStd := stddev(pressures)
		pMean := mean(pressures)
		if pStd < 0.005 {
			pressureScore = 0.1 // constant → simulated
		} else if pMean > 0 {
			pressureScore = gaussian(pStd/pMean, 0.2, 0.1)
		}
	}

	// --- (b) Radius / area variation ---
	var rxVals, ryVals []float64
	for _, t := range touch {
		if len(t) >= 6 {
			rxVals = append(rxVals, t[4])
			ryVals = append(ryVals, t[5])
		}
	}
	areaScore := 0.1
	if len(rxVals) >= 2 && len(ryVals) >= 2 {
		rxStd := stddev(rxVals)
		ryStd := stddev(ryVals)
		if rxStd < 0.5 && ryStd < 0.5 {
			areaScore = 0.1 // constant → simulated
		} else {
			areas := make([]float64, len(rxVals))
			for i := range rxVals {
				areas[i] = rxVals[i] * ryVals[i]
			}
			areaMean := mean(areas)
			if areaMean > 0 {
				areaCV := stddev(areas) / areaMean
				areaScore = gaussian(areaCV, 0.15, 0.08)
			}
		}
	}

	// --- (c) Pressure–radius correlation ---
	corrScore := 0.2
	var alignedP, alignedR []float64
	for _, t := range touch {
		if len(t) >= 6 && t[3] > 0 {
			alignedP = append(alignedP, t[3])
			alignedR = append(alignedR, t[4])
		}
	}
	if len(alignedP) >= 3 {
		corr := pearson(alignedP, alignedR)
		switch {
		case corr > 0.3:
			corrScore = 1.0
		case corr > 0:
			corrScore = corr * 2
		default:
			corrScore = 0.2
		}
	}

	return (pressureScore*0.20 + areaScore*0.15 + corrScore*0.10) / 0.45
}

// ===========================================================================
// B. Scroll Behavior (weight 0.25)
// ===========================================================================

// scoreScroll evaluates scroll gradualness, speed variation, direction
// changes, and pause patterns.
func scoreScroll(scroll [][]float64) float64 {
	if len(scroll) < 2 {
		return 0.5
	}

	n := len(scroll) - 1

	deltas := make([]float64, 0, n)
	dts := make([]float64, 0, n)
	for i := 0; i < n; i++ {
		if len(scroll[i]) < 2 || len(scroll[i+1]) < 2 {
			continue
		}
		deltas = append(deltas, scroll[i+1][0]-scroll[i][0])
		dts = append(dts, scroll[i+1][1]-scroll[i][1])
	}
	if len(deltas) == 0 {
		return 0.5
	}
	n = len(deltas)

	// B1. Gradualness — fraction of non-zero position changes.
	nonZero := 0.0
	for _, d := range deltas {
		if math.Abs(d) > 0 {
			nonZero++
		}
	}
	gradualness := nonZero / float64(n)
	s1 := gaussian(gradualness, 0.7, 0.2)

	// B2. Speed variation — CV of scroll speeds.
	var speeds []float64
	for i := 0; i < n; i++ {
		if dts[i] > 0 {
			speeds = append(speeds, math.Abs(deltas[i])/dts[i])
		}
	}
	s2 := 0.5
	if len(speeds) >= 2 {
		spMean := mean(speeds)
		if spMean > 0 {
			speedCV := stddev(speeds) / spMean
			s2 = gaussian(speedCV, 0.8, 0.35)
		}
	}

	// B3. Direction changes — fraction of sign reversals.
	//
	// FIX: humans reading a page often scroll in a single direction
	// (dirRatio = 0), which under the old gaussian(dirRatio, 0.2, 0.15)
	// only scored ~0.41.  New scheme: unidirectional scrolling is neutral-
	// to-good; only high-frequency back-and-forth flapping is penalised.
	dirChanges := 0.0
	for i := 1; i < n; i++ {
		if (deltas[i] > 0 && deltas[i-1] < 0) || (deltas[i] < 0 && deltas[i-1] > 0) {
			dirChanges++
		}
	}
	dirRatio := dirChanges / float64(n)
	var s3 float64
	if dirRatio <= 0.3 {
		// Unidirectional or minor back-scroll — natural human reading
		s3 = 1.0 - dirRatio // 0 → 1.0, 0.3 → 0.7
	} else {
		// High-frequency oscillation — bot-like
		s3 = gaussian(dirRatio, 0.5, 0.2)
	}

	// B4. Pause pattern — fraction of zero-change intervals.
	//
	// FIX: humans can scroll fluidly without any zero-delta frames
	// (pauseRatio = 0), which under old gaussian(pauseRatio, 0.25, 0.15)
	// only scored ~0.27.  New scheme: fluid scrolling is fine (0.8);
	// some pauses are most human-like (peak at 0.3); very high pause
	// ratio (rigid, choppy) is penalised.
	pauses := 0.0
	for _, d := range deltas {
		if math.Abs(d) == 0 {
			pauses++
		}
	}
	pauseRatio := pauses / float64(n)
	var s4 float64
	if pauseRatio < 0.1 {
		s4 = 0.8 // fluid scrolling — acceptable, not perfect
	} else {
		s4 = gaussian(pauseRatio, 0.3, 0.2)
	}

	return s1*0.30 + s2*0.25 + s3*0.20 + s4*0.25
}

// ===========================================================================
// C. Focus & Navigation (weight 0.20)
// ===========================================================================

// scoreFocus evaluates DOM focus interaction patterns.
//
// NOTE: his.ts discards all focusin events triggered by pointerdown (mouse
// clicks), so pure-mouse users produce an empty focus array.  This function
// is only called when len(focus) > 0; the available flag in ScoreHIS
// handles the empty case by redistributing weight to other dimensions.
func scoreFocus(focus [][]float64) float64 {
	if len(focus) == 0 {
		return 0.3 // shouldn't be reached, but safe fallback
	}

	n := len(focus)

	// C1. Interaction rate — fraction of focus events with keydown.
	interacted := 0.0
	for _, f := range focus {
		if len(f) >= 4 && f[3] > 0 {
			interacted++
		}
	}
	interactionRate := interacted / float64(n)
	s1 := interactionRate // direct use

	// C2. Tag diversity — unique tag codes normalised to 3 types.
	tagSet := make(map[int]bool)
	for _, f := range focus {
		if len(f) >= 3 {
			tagSet[int(f[2])] = true
		}
	}
	diversity := math.Min(float64(len(tagSet))/3.0, 1.0)

	// C3. TabIndex sequence — monotonically increasing ratio.
	var tabIndices []int
	for _, f := range focus {
		if len(f) >= 3 && f[1] > 0 {
			tabIndices = append(tabIndices, int(f[1]))
		}
	}
	s3 := 0.5 // neutral default
	if len(tabIndices) >= 2 {
		allZeros := true
		for _, t := range tabIndices {
			if t != 0 {
				allZeros = false
				break
			}
		}
		if allZeros {
			s3 = 0.2
		} else {
			increasing := 0.0
			for i := 1; i < len(tabIndices); i++ {
				if tabIndices[i] >= tabIndices[i-1] {
					increasing++
				}
			}
			s3 = increasing / float64(len(tabIndices)-1)
		}
	}

	// C4. Navigation rhythm — CV of inter-focus time gaps.
	s4 := 0.5
	if n >= 2 {
		var gaps []float64
		for i := 0; i < n-1; i++ {
			if len(focus[i]) >= 1 && len(focus[i+1]) >= 1 {
				gaps = append(gaps, focus[i+1][0]-focus[i][0])
			}
		}
		if len(gaps) >= 2 {
			gapMean := mean(gaps)
			if gapMean > 0 {
				gapCV := stddev(gaps) / gapMean
				s4 = gaussian(gapCV, 0.65, 0.3)
			}
		}
	}

	// C5. Valid tag rate — fraction of known interactive elements.
	valid := 0.0
	for _, f := range focus {
		if len(f) >= 3 && f[2] > 0 {
			valid++
		}
	}
	validRate := valid / float64(n)
	s5 := 0.7 + 0.3*validRate

	return s1*0.30 + diversity*0.15 + s3*0.15 + s4*0.25 + s5*0.15
}

// ===========================================================================
// D. Cross-Signal Validation (weight 0.15)
// ===========================================================================

// scoreCrossValidation evaluates consistency across signals.
//
// Weight reduced from 0.25 to 0.15: most sub-features here can be trivially
// spoofed by headless browsers (Playwright/Puppeteer set maxTouchPoints=0,
// dispatch pointermove with pointerType=mouse, etc.).  Keeping the weight
// low prevents this weak-discriminator from diluting the stronger signals.
//
// D3 (focus-movement correlation) is removed — it returned 0.5 for the
// majority of users and added zero discriminative value.
func scoreCrossValidation(p *model.HISPayload) float64 {
	hasPointer := len(p.Pointer) > 0
	hasTouch := len(p.Touch) > 0
	hasScroll := len(p.Scroll) >= 2
	mtp := p.MaxTouchPoints

	// D1. Device consistency (simplified)
	d1 := scoreDeviceConsistency(mtp, hasPointer, hasTouch)

	// D2. Signal temporal reasonableness (refactored)
	d2 := scoreTemporalReasonableness(p.Pointer, p.Touch, p.Scroll, hasPointer, hasTouch, hasScroll)

	// D3. Observed activity window (parameters tightened)
	d3 := scoreSessionDuration(p.Pointer, p.Touch, p.Scroll, hasPointer, hasTouch, hasScroll)

	score := d1*0.35 + d2*0.30 + d3*0.35
	log.DebugPrint("  HIS CrossVal detail: score=%.4f [d1=%.4f, d2=%.4f, d3=%.4f]", score, d1, d2, d3)
	return score
}

// scoreDeviceConsistency checks whether the signal types match the device.
//
// SIMPLIFIED from v3: only flag clear contradictions; avoid over-penalising
// legitimate edge-cases (tablet with external mouse, touchscreen laptop, etc.)
func scoreDeviceConsistency(mtp int, hasPointer, hasTouch bool) float64 {
	if !hasPointer && !hasTouch {
		return 0.3 // no movement data at all → suspicious
	}

	// Strong bot signal: touch events on a device that reports zero touch points.
	// Real browsers always set maxTouchPoints > 0 when touch is available.
	if mtp == 0 && hasTouch && !hasPointer {
		return 0.1
	}

	// All other combinations are considered within normal range:
	// - Desktop (mtp=0, hasPointer=true): fine
	// - Mobile (mtp>0, hasTouch=true): fine
	// - Tablet with external mouse (mtp>0, hasPointer=true): fine
	// - Touchscreen laptop (mtp>0, hasPointer=true, hasTouch=false): fine
	return 0.7
}

func hasMixedTimestampOrigins(pointer, touch, scroll [][]float64) bool {
	hasEpoch := false
	hasRelative := false
	inspect := func(rows [][]float64, timeIndex int) {
		for _, row := range rows {
			if len(row) <= timeIndex {
				continue
			}
			if row[timeIndex] > 1e10 {
				hasEpoch = true
			} else {
				hasRelative = true
			}
		}
	}
	inspect(pointer, 2)
	inspect(touch, 2)
	inspect(scroll, 1)
	return hasEpoch && hasRelative
}

func signalTimeSpan(rows [][]float64, timeIndex int) float64 {
	if len(rows) < 2 || len(rows[0]) <= timeIndex || len(rows[len(rows)-1]) <= timeIndex {
		return 0
	}
	span := rows[len(rows)-1][timeIndex] - rows[0][timeIndex]
	if span < 0 {
		return 0
	}
	return span
}

// scoreTemporalReasonableness replaces the old scoreTemporalAlignment.
//
// OLD LOGIC (WRONG): rewarded overlap between movement and scroll time ranges.
// Humans scroll and move the mouse SEQUENTIALLY (move → scroll → move), so
// their ranges do NOT overlap — they would have scored near 0.
// Bots dispatch events CONCURRENTLY, giving perfect overlap — they scored 1.0.
//
// NEW LOGIC: simply checks that both signals' midpoints are within a
// reasonable time window of each other (≤ 30 s apart is normal).
func scoreTemporalReasonableness(pointer, touch, scroll [][]float64, hasPointer, hasTouch, hasScroll bool) float64 {
	if hasMixedTimestampOrigins(pointer, touch, scroll) {
		return 0.6 // incomparable clocks: neutral, not evidence of automation
	}
	if !hasScroll {
		return 0.6 // cannot compare, neutral-positive
	}
	if len(scroll[0]) < 2 || len(scroll[len(scroll)-1]) < 2 {
		return 0.6
	}

	// Movement midpoint
	var mMid float64
	hasMovement := false
	if hasPointer && len(pointer[0]) >= 3 && len(pointer[len(pointer)-1]) >= 3 {
		mMid = (pointer[0][2] + pointer[len(pointer)-1][2]) / 2.0
		hasMovement = true
	} else if hasTouch && len(touch[0]) >= 3 && len(touch[len(touch)-1]) >= 3 {
		mMid = (touch[0][2] + touch[len(touch)-1][2]) / 2.0
		hasMovement = true
	}
	if !hasMovement {
		return 0.6
	}

	// Scroll midpoint
	sMid := (scroll[0][1] + scroll[len(scroll)-1][1]) / 2.0

	timeDiff := math.Abs(mMid - sMid)
	switch {
	case timeDiff > 60000:
		return 0.2 // 60 s+ apart → clearly unreasonable
	case timeDiff > 30000:
		return 0.5 // 30–60 s apart → slightly suspicious
	default:
		return 0.7 // within 30 s → normal sequential interaction
	}
}

// scoreSessionDuration checks whether the observed sample window is plausible.
// The ALTCHA collector retains a rolling sample buffer, so this is not the full
// page session duration.
//
// Parameters tightened vs v3:
//   - < 300 ms: almost certainly scripted → 0.05
//   - 300–800 ms: very fast → 0.3
//   - 800 ms–20 s: gaussian(d, 4000, 2000); human reading+interaction ~4 s
//   - 20–120 s: long but plausible → 0.7
//   - > 120 s: suspicious (idle script, long wait) → 0.4
func scoreSessionDuration(pointer, touch, scroll [][]float64, hasPointer, hasTouch, hasScroll bool) float64 {
	mixedOrigins := hasMixedTimestampOrigins(pointer, touch, scroll)
	if mixedOrigins {
		// Cross-signal offsets cannot be compared. Use the longest trustworthy
		// within-signal window instead of producing an epoch-sized duration.
		duration := math.Max(signalTimeSpan(pointer, 2), math.Max(signalTimeSpan(touch, 2), signalTimeSpan(scroll, 1)))
		return scoreObservationDuration(duration)
	}

	var allTimes []float64
	if hasPointer && len(pointer[0]) >= 3 && len(pointer[len(pointer)-1]) >= 3 {
		allTimes = append(allTimes, pointer[0][2], pointer[len(pointer)-1][2])
	}
	if hasTouch && len(touch[0]) >= 3 && len(touch[len(touch)-1]) >= 3 {
		allTimes = append(allTimes, touch[0][2], touch[len(touch)-1][2])
	}
	if hasScroll && len(scroll) >= 2 && len(scroll[0]) >= 2 && len(scroll[len(scroll)-1]) >= 2 {
		allTimes = append(allTimes, scroll[0][1], scroll[len(scroll)-1][1])
	}
	if len(allTimes) == 0 {
		return 0.5
	}

	minT := allTimes[0]
	maxT := allTimes[0]
	for _, t := range allTimes {
		if t < minT {
			minT = t
		}
		if t > maxT {
			maxT = t
		}
	}
	duration := maxT - minT
	return scoreObservationDuration(duration)
}

func scoreObservationDuration(duration float64) float64 {
	switch {
	case duration < 300:
		return 0.05 // sub-300 ms → almost certainly scripted
	case duration < 800:
		return 0.3 // fast but possible
	case duration < 20000:
		return gaussian(duration, 4000, 2000) // peak at 4 s
	case duration < 120000:
		return 0.7 // long session, still plausible
	default:
		return 0.4 // very long → idle / scripted wait
	}
}

// ===========================================================================
// Helper functions
// ===========================================================================

// gaussian returns exp(-0.5 * ((x - mu) / sigma)^2).
func gaussian(x, mu, sigma float64) float64 {
	d := (x - mu) / sigma
	return math.Exp(-0.5 * d * d)
}

// clamp restricts v to [min, max]. NaN is mapped to min (fail-closed).
func clamp(v, min, max float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, -1) {
		return min
	}
	if math.IsInf(v, 1) {
		return max
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

// euclidean returns the 2-D distance between two points.
func euclidean(a, b []float64) float64 {
	dx := b[0] - a[0]
	dy := b[1] - a[1]
	return math.Sqrt(dx*dx + dy*dy)
}

// mean returns the arithmetic mean of a float slice.
func mean(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

// stddev returns the population standard deviation.
func stddev(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	m := mean(vals)
	sumSq := 0.0
	for _, v := range vals {
		d := v - m
		sumSq += d * d
	}
	return math.Sqrt(sumSq / float64(len(vals)))
}

// pearson returns the Pearson correlation coefficient between two slices.
// Returns 0 when the coefficient is undefined.
func pearson(x, y []float64) float64 {
	n := len(x)
	if n < 2 || n != len(y) {
		return 0
	}
	mx := mean(x)
	my := mean(y)
	num := 0.0
	dx2 := 0.0
	dy2 := 0.0
	for i := 0; i < n; i++ {
		dx := x[i] - mx
		dy := y[i] - my
		num += dx * dy
		dx2 += dx * dx
		dy2 += dy * dy
	}
	denom := math.Sqrt(dx2 * dy2)
	if denom == 0 {
		return 0
	}
	return num / denom
}

// splitByPause splits a trajectory into segments at pauses > thresholdMs.
// The timestamp is expected at index 2 of each sample.
func splitByPause(samples [][]float64, thresholdMs float64) [][][]float64 {
	if len(samples) == 0 {
		return nil
	}
	var segments [][][]float64
	current := [][]float64{samples[0]}
	for i := 1; i < len(samples); i++ {
		dt := samples[i][2] - samples[i-1][2]
		if dt > thresholdMs {
			segments = append(segments, current)
			current = [][]float64{samples[i]}
		} else {
			current = append(current, samples[i])
		}
	}
	segments = append(segments, current)
	return segments
}

// weightedAvg computes the weighted average of scores using integer weights.
func weightedAvg(scores []float64, weights []int) float64 {
	totalWeight := 0.0
	sum := 0.0
	for i, s := range scores {
		w := float64(weights[i])
		sum += s * w
		totalWeight += w
	}
	if totalWeight == 0 {
		return 0.5
	}
	return sum / totalWeight
}

// calcSpeeds returns per-step speeds (px/ms) from trajectory samples.
func calcSpeeds(seg [][]float64) []float64 {
	speeds := make([]float64, len(seg)-1)
	for i := 0; i < len(seg)-1; i++ {
		dist := euclidean(seg[i], seg[i+1])
		dt := seg[i+1][2] - seg[i][2]
		if dt > 0 {
			speeds[i] = dist / dt
		}
	}
	return speeds
}

// calcAccelerations returns per-step accelerations from speeds.
// Uses the midpoint timestamps of the speed intervals.
func calcAccelerations(speeds []float64, seg [][]float64) []float64 {
	if len(speeds) < 2 {
		return nil
	}
	accels := make([]float64, len(speeds)-1)
	for i := 0; i < len(speeds)-1; i++ {
		dt := (seg[i+2][2] - seg[i][2]) / 2.0
		if dt > 0 {
			accels[i] = (speeds[i+1] - speeds[i]) / dt
		}
	}
	return accels
}

// calcJerks returns per-step jerk magnitudes from accelerations.
func calcJerks(accels []float64, seg [][]float64) []float64 {
	if len(accels) < 2 {
		return nil
	}
	jerks := make([]float64, len(accels)-1)
	for i := 0; i < len(accels)-1; i++ {
		dt := seg[i+2][2] - seg[i][2]
		if dt > 0 {
			jerks[i] = math.Abs(accels[i+1]-accels[i]) / dt
		}
	}
	return jerks
}

// calcCurvatures returns discrete Menger curvatures for consecutive triples.
// κ[i] = 2|cross(p[i+1]−p[i], p[i+2]−p[i])| / (|a|·|b|·|c|)
func calcCurvatures(seg [][]float64) []float64 {
	if len(seg) < 3 {
		return nil
	}
	curvs := make([]float64, len(seg)-2)
	for i := 0; i < len(seg)-2; i++ {
		ax := seg[i+1][0] - seg[i][0]
		ay := seg[i+1][1] - seg[i][1]
		bx := seg[i+2][0] - seg[i][0]
		by := seg[i+2][1] - seg[i][1]
		cx := seg[i+2][0] - seg[i+1][0]
		cy := seg[i+2][1] - seg[i+1][1]

		cross := math.Abs(ax*by - ay*bx)
		a := math.Sqrt(ax*ax + ay*ay)
		b := math.Sqrt(bx*bx + by*by)
		c := math.Sqrt(cx*cx + cy*cy)

		if a*b*c > 0 {
			curvs[i] = 2 * cross / (a * b * c)
		}
	}
	return curvs
}

// scoreStraightness maps trajectory straightness to a human-likeness score.
func scoreStraightness(seg [][]float64) float64 {
	if len(seg) < 4 {
		return 0.5
	}
	curveLength := 0.0
	for i := 0; i < len(seg)-1; i++ {
		curveLength += euclidean(seg[i], seg[i+1])
	}
	if curveLength < 20 {
		return 0.5
	}
	return gaussian(calcStraightness(seg), 0.82, 0.12)
}

// calcStraightness returns the straightness ratio for a segment.
// ratio = directDist / curveLength  (1.0 = perfect line, lower = more curved).
func calcStraightness(seg [][]float64) float64 {
	if len(seg) < 2 {
		return 1.0
	}
	direct := euclidean(seg[0], seg[len(seg)-1])
	curveLen := 0.0
	for i := 0; i < len(seg)-1; i++ {
		curveLen += euclidean(seg[i], seg[i+1])
	}
	if curveLen == 0 {
		return 1.0
	}
	return direct / curveLen
}
