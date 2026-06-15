package captcha

import (
	"afcap/fs"
	"image"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/golang/freetype"
)

// TestMain sets up font resources in a temporary directory before running tests.
// The font is loaded from static/resources/arphic.ttf and placed into a
// system temp directory (auto-cleaned by Go), avoiding any writes to the
// source tree.
func TestMain(m *testing.M) {
	// Create a temp dir outside the source tree
	tmpDir, err := os.MkdirTemp("", "captcha-test-*")
	if err == nil {
		defer os.RemoveAll(tmpDir)

		// Read the font from the project's static/resources directory.
		// When go test runs, cwd is the package directory (lib/captcha).
		fontSrc := filepath.Join("..", "..", "static", "resources", "arphic.ttf")
		fontData, readErr := os.ReadFile(fontSrc)
		if readErr == nil {
			// setFont uses draw2d.NewSyncFolderFontCache("./arphic.ttf")
			// which expects a DIRECTORY named "arphic.ttf" containing .ttf files.
			// We create that structure inside the temp dir and chdir there.
			fontCacheDir := filepath.Join(tmpDir, "arphic.ttf")
			_ = os.MkdirAll(fontCacheDir, 0750)
			_ = os.WriteFile(filepath.Join(fontCacheDir, "arphic.ttf"), fontData, 0644)

			font, parseErr := freetype.ParseFont(fontData)
			if parseErr == nil {
				fs.CaptchaFont = font
			}
		}

		// Change working directory to temp so setFont's
		// NewSyncFolderFontCache("./arphic.ttf") resolves correctly.
		origDir, _ := os.Getwd()
		_ = os.Chdir(tmpDir)
		code := m.Run()
		_ = os.Chdir(origDir)
		os.Exit(code)
	}

	// Fallback: run tests without font (OutPut tests will be skipped)
	os.Exit(m.Run())
}

// fontAvailable reports whether the TTF font was successfully loaded.
func fontAvailable() bool {
	return fs.CaptchaFont != nil
}

// ---------- NewCaptcha ----------

func TestNewCaptcha(t *testing.T) {
	c := NewCaptcha(200, 80, 6)
	if c == nil {
		t.Fatal("NewCaptcha returned nil")
	}
	if c.W != 200 {
		t.Errorf("W = %d, want 200", c.W)
	}
	if c.H != 80 {
		t.Errorf("H = %d, want 80", c.H)
	}
	if c.CodeLen != 6 {
		t.Errorf("CodeLen = %d, want 6", c.CodeLen)
	}
}

func TestNewCaptchaDefaultValues(t *testing.T) {
	c := NewCaptcha(100, 50, 0)
	if c == nil {
		t.Fatal("NewCaptcha returned nil")
	}
	if c.W != 100 || c.H != 50 {
		t.Errorf("dimensions = (%d, %d), want (100, 50)", c.W, c.H)
	}
	if c.CodeLen != 0 {
		t.Errorf("CodeLen = %d, want 0 (not auto-corrected at creation)", c.CodeLen)
	}
}

// ---------- OutPut with math mode ----------

func TestOutPutMathMode(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping OutPut test")
	}

	c := NewCaptcha(200, 80, 4)
	c.SetMode(1)

	answer, img := c.OutPut()

	if answer == "" {
		t.Error("math mode: answer is empty")
	}
	if img == nil {
		t.Fatal("math mode: image is nil")
	}

	bounds := img.Bounds()
	if bounds.Dx() != 200 || bounds.Dy() != 80 {
		t.Errorf("image dimensions = (%d, %d), want (200, 80)", bounds.Dx(), bounds.Dy())
	}

	// The answer should be a valid integer (result of the math formula)
	_, err := strconv.Atoi(answer)
	if err != nil {
		t.Errorf("math mode answer %q is not a valid integer: %v", answer, err)
	}
}

func TestOutPutMathModeMultipleCalls(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping OutPut test")
	}

	c := NewCaptcha(200, 80, 4)
	c.SetMode(1)

	// Call OutPut multiple times to ensure it doesn't panic and returns valid results
	for i := 0; i < 5; i++ {
		answer, img := c.OutPut()
		if answer == "" {
			t.Errorf("call %d: answer is empty", i)
		}
		if img == nil {
			t.Errorf("call %d: image is nil", i)
		}
	}
}

// ---------- OutPut with default mode ----------

func TestOutPutDefaultMode(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping OutPut test")
	}

	c := NewCaptcha(150, 60, 5)
	// Default mode is 0 (text)

	answer, img := c.OutPut()

	if answer == "" {
		t.Error("default mode: answer is empty")
	}
	if img == nil {
		t.Fatal("default mode: image is nil")
	}

	bounds := img.Bounds()
	if bounds.Dx() != 150 || bounds.Dy() != 60 {
		t.Errorf("image dimensions = (%d, %d), want (150, 60)", bounds.Dx(), bounds.Dy())
	}

	// In default mode, answer length should match CodeLen
	if len(answer) != 5 {
		t.Errorf("default mode: answer length = %d, want 5 (CodeLen)", len(answer))
	}
}

func TestOutPutDefaultModeVariousCodeLens(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping OutPut test")
	}

	for _, codeLen := range []int{3, 4, 6, 8} {
		c := NewCaptcha(200, 80, codeLen)
		answer, img := c.OutPut()
		if answer == "" {
			t.Errorf("CodeLen=%d: answer is empty", codeLen)
		}
		if img == nil {
			t.Errorf("CodeLen=%d: image is nil", codeLen)
		}
		if len(answer) != codeLen {
			t.Errorf("CodeLen=%d: answer length = %d, want %d", codeLen, len(answer), codeLen)
		}
	}
}

// ---------- RangeRand ----------

func TestRangeRand(t *testing.T) {
	c := NewCaptcha(100, 50, 4)

	tests := []struct {
		name string
		min  int64
		max  int64
	}{
		{"positive range", 0, 10},
		{"single value", 5, 5},
		{"large range", 0, 1000},
		{"range starting above zero", 100, 200},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 100; i++ {
				val := c.RangeRand(tt.min, tt.max)
				if val < tt.min || val > tt.max {
					t.Errorf("RangeRand(%d, %d) = %d, out of range [%d, %d]",
						tt.min, tt.max, val, tt.min, tt.max)
				}
			}
		})
	}
}

func TestRangeRandDistribution(t *testing.T) {
	c := NewCaptcha(100, 50, 4)

	// Over many calls, we should see at least 2 distinct values for a range > 1
	seen := make(map[int64]bool)
	for i := 0; i < 200; i++ {
		val := c.RangeRand(0, 10)
		seen[val] = true
	}
	if len(seen) < 2 {
		t.Errorf("RangeRand(0, 10) produced only %d distinct values over 200 calls", len(seen))
	}
}

func TestRangeRandNegativeRange(t *testing.T) {
	c := NewCaptcha(100, 50, 4)

	for i := 0; i < 100; i++ {
		val := c.RangeRand(-5, 5)
		if val < -5 || val > 5 {
			t.Errorf("RangeRand(-5, 5) = %d, out of range [-5, 5]", val)
		}
	}
}

// ---------- SetMode ----------

func TestSetMode(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping SetMode test")
	}

	c := NewCaptcha(200, 80, 4)

	// Test mode 0 (text)
	c.SetMode(0)
	answer0, img0 := c.OutPut()
	if answer0 == "" || img0 == nil {
		t.Error("mode 0: empty answer or nil image")
	}
	if len(answer0) != 4 {
		t.Errorf("mode 0: answer length = %d, want 4 (CodeLen)", len(answer0))
	}

	// Test mode 1 (math)
	c.SetMode(1)
	answer1, img1 := c.OutPut()
	if answer1 == "" || img1 == nil {
		t.Error("mode 1: empty answer or nil image")
	}
	_, err := strconv.Atoi(answer1)
	if err != nil {
		t.Errorf("mode 1: answer %q is not a valid integer: %v", answer1, err)
	}
}

// ---------- SetFontSize ----------

func TestSetFontSize(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping SetFontSize test")
	}

	c := NewCaptcha(200, 80, 4)

	// Set a custom font size and verify OutPut still works
	c.SetFontSize(30)
	if c.FontSize != 30 {
		t.Errorf("FontSize = %f, want 30", c.FontSize)
	}

	answer, img := c.OutPut()
	if answer == "" {
		t.Error("after SetFontSize(30): answer is empty")
	}
	if img == nil {
		t.Error("after SetFontSize(30): image is nil")
	}
}

func TestSetFontSizeSmall(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping SetFontSize test")
	}

	c := NewCaptcha(200, 80, 4)
	c.SetFontSize(10)

	answer, img := c.OutPut()
	if answer == "" {
		t.Error("after SetFontSize(10): answer is empty")
	}
	if img == nil {
		t.Error("after SetFontSize(10): image is nil")
	}
}

func TestSetFontSizeDefault(t *testing.T) {
	if !fontAvailable() {
		t.Skip("font not available, skipping SetFontSize test")
	}

	// When FontSize is not set (0), setFont defaults it to defaultFontSize (25)
	c := NewCaptcha(200, 80, 4)
	answer, img := c.OutPut()
	if answer == "" {
		t.Error("default font size: answer is empty")
	}
	if img == nil {
		t.Error("default font size: image is nil")
	}
	// After OutPut, FontSize should have been set to the default
	if c.FontSize != defaultFontSize {
		t.Errorf("FontSize after OutPut = %f, want %f (defaultFontSize)", c.FontSize, float64(defaultFontSize))
	}
}

// ---------- initCanvas (internal) ----------

func TestInitCanvas(t *testing.T) {
	c := NewCaptcha(120, 60, 4)
	img := c.initCanvas()

	if img == nil {
		t.Fatal("initCanvas returned nil")
	}

	bounds := img.Bounds()
	if bounds.Dx() != 120 {
		t.Errorf("canvas width = %d, want 120", bounds.Dx())
	}
	if bounds.Dy() != 60 {
		t.Errorf("canvas height = %d, want 60", bounds.Dy())
	}
}

// ---------- newGraphicContext (from draw.go) ----------

func TestNewGraphicContext(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 100, 50))
	gc := newGraphicContext(img)
	if gc == nil {
		t.Fatal("newGraphicContext returned nil")
	}
}
