package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// StripJSONC strips // line comments, /* */ block comments, and trailing commas
// outside JSON string literals while preserving URLs such as "wss://..." inside strings.
func StripJSONC(text string) string {
	src := strings.TrimPrefix(text, "\uFEFF")
	var noComments strings.Builder
	noComments.Grow(len(src))

	inString := false
	for i := 0; i < len(src); {
		ch := src[i]
		if inString {
			noComments.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				noComments.WriteByte(src[i+1])
				i += 2
				continue
			}
			if ch == '"' {
				inString = false
			}
			i++
			continue
		}
		if ch == '"' {
			inString = true
			noComments.WriteByte(ch)
			i++
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '/' {
			i += 2
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					noComments.WriteByte('\n')
				}
				i++
			}
			if i+1 < len(src) {
				i += 2
			} else {
				i = len(src)
			}
			continue
		}
		noComments.WriteByte(ch)
		i++
	}

	step1 := noComments.String()
	var clean strings.Builder
	clean.Grow(len(step1))
	inString = false
	for i := 0; i < len(step1); {
		ch := step1[i]
		if inString {
			clean.WriteByte(ch)
			if ch == '\\' && i+1 < len(step1) {
				clean.WriteByte(step1[i+1])
				i += 2
				continue
			}
			if ch == '"' {
				inString = false
			}
			i++
			continue
		}
		if ch == '"' {
			inString = true
			clean.WriteByte(ch)
			i++
			continue
		}
		if ch == ',' {
			j := i + 1
			for j < len(step1) && unicode.IsSpace(rune(step1[j])) {
				j++
			}
			if j < len(step1) && (step1[j] == '}' || step1[j] == ']') {
				i++
				continue
			}
		}
		clean.WriteByte(ch)
		i++
	}
	return clean.String()
}

func ParseJSONCMap(text, sourceLabel string) (map[string]any, error) {
	if sourceLabel == "" {
		sourceLabel = "config"
	}
	var parsed map[string]any
	dec := json.NewDecoder(strings.NewReader(StripJSONC(text)))
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("invalid JSON config in %s: %w", sourceLabel, err)
	}
	if parsed == nil {
		return nil, fmt.Errorf("invalid JSON config in %s: root value must be a JSON object", sourceLabel)
	}
	return parsed, nil
}

type LoadedJSONConfig struct {
	Config     map[string]any
	ConfigPath string
	BaseDir    string
	RawClean   []byte
}

func LoadJSONConfig(configFilePath string) (*LoadedJSONConfig, error) {
	absPath, err := filepath.Abs(configFilePath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("config file not found: %s", absPath)
		}
		return nil, err
	}
	cleaned := StripJSONC(string(raw))
	parsed, err := ParseJSONCMap(cleaned, absPath)
	if err != nil {
		return nil, err
	}
	return &LoadedJSONConfig{
		Config:     parsed,
		ConfigPath: absPath,
		BaseDir:    filepath.Dir(absPath),
		RawClean:   []byte(cleaned),
	}, nil
}

func ResolvePathFromConfig(val string, baseDir string) string {
	if val == "" || strings.Contains(val, "-----BEGIN ") {
		return val
	}
	if filepath.IsAbs(val) || isWindowsDrivePath(val) {
		return val
	}
	return filepath.Join(baseDir, val)
}

func ResolveKeySpecFromConfig(val string, baseDir string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "ed25519 ") || strings.Contains(trimmed, "-----BEGIN ") || strings.Contains(trimmed, "\n") {
		return trimmed
	}
	if filepath.IsAbs(trimmed) || isWindowsDrivePath(trimmed) {
		return trimmed
	}
	return filepath.Join(baseDir, trimmed)
}

func ResolveEndpointFromConfig(endpoint string, baseDir string) string {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") ||
		strings.HasPrefix(trimmed, `.\\`) || strings.HasPrefix(trimmed, `..\`) ||
		strings.HasPrefix(trimmed, `.\`) {
		return filepath.Join(baseDir, trimmed)
	}
	if strings.HasPrefix(trimmed, "unix:./") || strings.HasPrefix(trimmed, "unix:../") ||
		strings.HasPrefix(trimmed, `unix:.\`) || strings.HasPrefix(trimmed, `unix:..\`) {
		return "unix:" + filepath.Join(baseDir, trimmed[5:])
	}
	return trimmed
}

func isWindowsDrivePath(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
		s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}
