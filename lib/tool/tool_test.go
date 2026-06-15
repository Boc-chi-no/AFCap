package tool

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ---------- ConcatStrings ----------

func TestConcatStrings(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  string
	}{
		{"multiple strings", []string{"hello", " ", "world"}, "hello world"},
		{"empty strings", []string{"", "", ""}, ""},
		{"single string", []string{"hello"}, "hello"},
		{"no args", nil, ""},
		{"mixed empty and non-empty", []string{"a", "", "b"}, "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ConcatStrings(tt.input...)
			if got != tt.want {
				t.Errorf("ConcatStrings(%v) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// ---------- Uint32ToBase62String ----------

func TestUint32ToBase62String(t *testing.T) {
	tests := []struct {
		name  string
		input uint32
		want  string
	}{
		{"zero", 0, "0"},
		{"sixty-one returns Z", 61, "Z"},
		{"ten returns a", 10, "a"},
		{"thirty-six returns A", 36, "A"},
		{"sixty-two is base62 10", 62, "01"},
		{"large value 1000", 1000, "8g"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Uint32ToBase62String(tt.input)
			if got != tt.want {
				t.Errorf("Uint32ToBase62String(%d) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// ---------- GetToken ----------

func TestGetToken(t *testing.T) {
	t.Run("returns string of specified length", func(t *testing.T) {
		token, err := GetToken(16)
		if err != nil {
			t.Fatalf("GetToken(16) returned error: %v", err)
		}
		if len(token) != 16 {
			t.Errorf("GetToken(16) returned string of length %d, want 16", len(token))
		}
	})

	t.Run("two calls return different tokens", func(t *testing.T) {
		t1, err := GetToken(32)
		if err != nil {
			t.Fatalf("first GetToken returned error: %v", err)
		}
		t2, err := GetToken(32)
		if err != nil {
			t.Fatalf("second GetToken returned error: %v", err)
		}
		if t1 == t2 {
			t.Errorf("two calls to GetToken returned identical tokens: %q", t1)
		}
	})

	t.Run("zero length returns error", func(t *testing.T) {
		_, err := GetToken(0)
		if err == nil {
			t.Error("GetToken(0) should return an error")
		}
	})

	t.Run("negative length returns error", func(t *testing.T) {
		_, err := GetToken(-1)
		if err == nil {
			t.Error("GetToken(-1) should return an error")
		}
	})

	t.Run("various lengths", func(t *testing.T) {
		for _, length := range []int{1, 5, 10, 64} {
			token, err := GetToken(length)
			if err != nil {
				t.Fatalf("GetToken(%d) returned error: %v", length, err)
			}
			if len(token) != length {
				t.Errorf("GetToken(%d) returned string of length %d", length, len(token))
			}
		}
	})
}

// ---------- FileExist ----------

func TestFileExist(t *testing.T) {
	t.Run("existing file", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "testfile.txt")
		if err := os.WriteFile(tmpFile, []byte("test"), 0644); err != nil {
			t.Fatalf("failed to create temp file: %v", err)
		}
		if !FileExist(tmpFile) {
			t.Errorf("FileExist(%q) = false, want true", tmpFile)
		}
	})

	t.Run("non-existing file", func(t *testing.T) {
		if FileExist("/this/path/does/not/exist/file_xyz_123.txt") {
			t.Error("FileExist for non-existing file = true, want false")
		}
	})

	t.Run("existing directory", func(t *testing.T) {
		dir := t.TempDir()
		if !FileExist(dir) {
			t.Errorf("FileExist(%q) = false for existing directory, want true", dir)
		}
	})
}

// ---------- HTTPAddPrefix ----------

func TestHTTPAddPrefix(t *testing.T) {
	t.Run("prefix is added to request URL path", func(t *testing.T) {
		var capturedPath string
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedPath = r.URL.Path
		})

		wrapped := HTTPAddPrefix("/api/v1", handler)
		req := httptest.NewRequest("GET", "http://example.com/users", nil)
		w := httptest.NewRecorder()
		wrapped.ServeHTTP(w, req)

		if capturedPath != "/api/v1/users" {
			t.Errorf("captured path = %q, want %q", capturedPath, "/api/v1/users")
		}
	})

	t.Run("empty prefix returns original handler unchanged", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
		wrapped := HTTPAddPrefix("", handler)
		// When prefix is empty, the original handler is returned directly
		req := httptest.NewRequest("GET", "http://example.com/test", nil)
		w := httptest.NewRecorder()
		wrapped.ServeHTTP(w, req)
		// No panic means success
	})

	t.Run("prefix with root path", func(t *testing.T) {
		var capturedPath string
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedPath = r.URL.Path
		})

		wrapped := HTTPAddPrefix("/prefix", handler)
		req := httptest.NewRequest("GET", "http://example.com/", nil)
		w := httptest.NewRecorder()
		wrapped.ServeHTTP(w, req)

		if capturedPath != "/prefix/" {
			t.Errorf("captured path = %q, want %q", capturedPath, "/prefix/")
		}
	})
}

// ---------- IsDataMatchingFilter ----------

func TestIsDataMatchingFilter(t *testing.T) {
	tests := []struct {
		name   string
		data   map[string]interface{}
		filter map[string]interface{}
		want   bool
	}{
		{
			"matching data",
			map[string]interface{}{"name": "Alice", "age": 30, "city": "NYC"},
			map[string]interface{}{"name": "Alice", "age": 30},
			true,
		},
		{
			"non-matching value",
			map[string]interface{}{"name": "Alice", "age": 30},
			map[string]interface{}{"name": "Bob"},
			false,
		},
		{
			"empty filter matches everything",
			map[string]interface{}{"name": "Alice", "age": 30},
			map[string]interface{}{},
			true,
		},
		{
			"nil filter matches everything",
			map[string]interface{}{"name": "Alice"},
			nil,
			true,
		},
		{
			"missing key in data does not match",
			map[string]interface{}{"name": "Alice"},
			map[string]interface{}{"email": "alice@example.com"},
			false,
		},
		{
			"empty data with non-empty filter",
			map[string]interface{}{},
			map[string]interface{}{"name": "Alice"},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsDataMatchingFilter(tt.data, tt.filter)
			if got != tt.want {
				t.Errorf("IsDataMatchingFilter() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ---------- If ----------

func TestIf(t *testing.T) {
	tests := []struct {
		name      string
		condition bool
		trueVal   interface{}
		falseVal  interface{}
		want      interface{}
	}{
		{"true returns trueVal", true, "yes", "no", "yes"},
		{"false returns falseVal", false, "yes", "no", "no"},
		{"true with int values", true, 42, 0, 42},
		{"false with int values", false, 42, 0, 0},
		{"true with nil falseVal", true, "value", nil, "value"},
		{"false with nil trueVal", false, nil, "fallback", "fallback"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := If(tt.condition, tt.trueVal, tt.falseVal)
			if got != tt.want {
				t.Errorf("If(%v, %v, %v) = %v, want %v",
					tt.condition, tt.trueVal, tt.falseVal, got, tt.want)
			}
		})
	}
}

// ---------- EncodeURI ----------

func TestEncodeURI(t *testing.T) {
	t.Run("normal URL", func(t *testing.T) {
		u, err := EncodeURI("https://example.com/path")
		if err != nil {
			t.Fatalf("EncodeURI returned error: %v", err)
		}
		if u == nil {
			t.Fatal("EncodeURI returned nil URL")
		}
		if u.Scheme != "https" {
			t.Errorf("scheme = %q, want %q", u.Scheme, "https")
		}
		if u.Host != "example.com" {
			t.Errorf("host = %q, want %q", u.Host, "example.com")
		}
	})

	t.Run("URL with special characters in path", func(t *testing.T) {
		u, err := EncodeURI("https://example.com/hello world")
		if err != nil {
			t.Fatalf("EncodeURI returned error: %v", err)
		}
		if u == nil {
			t.Fatal("EncodeURI returned nil URL")
		}
		// The path should be encoded (space becomes %20)
		if strings.Contains(u.Path, " ") {
			t.Errorf("path contains unencoded space: %q", u.Path)
		}
	})

	t.Run("URL with query string", func(t *testing.T) {
		u, err := EncodeURI("https://example.com/search?q=test&page=1")
		if err != nil {
			t.Fatalf("EncodeURI returned error: %v", err)
		}
		if u == nil {
			t.Fatal("EncodeURI returned nil URL")
		}
		if u.Host != "example.com" {
			t.Errorf("host = %q, want %q", u.Host, "example.com")
		}
	})

	t.Run("empty string returns error", func(t *testing.T) {
		_, err := EncodeURI("")
		if err == nil {
			t.Error("EncodeURI('') should return an error for empty string")
		}
	})
}

// ---------- GlobalCounterSafeAdd ----------

func TestGlobalCounterSafeAdd(t *testing.T) {
	// Reset the global counter for a clean test
	GlobalCounter.Store(0)

	v1 := GlobalCounterSafeAdd(1)
	if v1 != 1 {
		t.Errorf("first SafeAdd(1) = %d, want 1", v1)
	}

	v2 := GlobalCounterSafeAdd(5)
	if v2 != 6 {
		t.Errorf("second SafeAdd(5) = %d, want 6", v2)
	}

	v3 := GlobalCounterSafeAdd(10)
	if v3 != 16 {
		t.Errorf("third SafeAdd(10) = %d, want 16", v3)
	}
}

// ---------- Time ----------

func TestTime(t *testing.T) {
	ts := Time()
	if ts <= 0 {
		t.Errorf("Time() = %d, want positive integer", ts)
	}
	// Should be a reasonable Unix timestamp (after year 2020)
	if ts < 1577836800 {
		t.Errorf("Time() = %d, seems too small for a current timestamp", ts)
	}
}

// ---------- Now ----------

func TestNow(t *testing.T) {
	s := Now()
	if s == "" {
		t.Error("Now() returned empty string")
	}
	// Should match the datetime format: YYYY-MM-DD HH:MM:SS
	re := regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`)
	if !re.MatchString(s) {
		t.Errorf("Now() = %q, does not match format 'YYYY-MM-DD HH:MM:SS'", s)
	}
}

// ---------- NowDay ----------

func TestNowDay(t *testing.T) {
	s := NowDay()
	if s == "" {
		t.Error("NowDay() returned empty string")
	}
	// Should match the date format: YYYYMMDD (8 digits)
	re := regexp.MustCompile(`^\d{8}$`)
	if !re.MatchString(s) {
		t.Errorf("NowDay() = %q, does not match format 'YYYYMMDD'", s)
	}
}

// ---------- Mkdir ----------

func TestMkdir(t *testing.T) {
	t.Run("creates new directory", func(t *testing.T) {
		parent := t.TempDir()
		newDir := filepath.Join(parent, "newdir")

		err := Mkdir(newDir)
		if err != nil {
			t.Fatalf("Mkdir(%q) returned error: %v", newDir, err)
		}

		info, err := os.Stat(newDir)
		if err != nil {
			t.Fatalf("directory was not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("created path is not a directory")
		}
	})

	t.Run("creates nested directories", func(t *testing.T) {
		parent := t.TempDir()
		nested := filepath.Join(parent, "a", "b", "c")

		err := Mkdir(nested)
		if err != nil {
			t.Fatalf("Mkdir(%q) returned error: %v", nested, err)
		}

		info, err := os.Stat(nested)
		if err != nil {
			t.Fatalf("nested directory was not created: %v", err)
		}
		if !info.IsDir() {
			t.Error("created path is not a directory")
		}
	})

	t.Run("existing directory does not error", func(t *testing.T) {
		dir := t.TempDir()
		err := Mkdir(dir)
		if err != nil {
			t.Errorf("Mkdir on existing directory returned error: %v", err)
		}
	})
}
