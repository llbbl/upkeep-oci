package compose

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNilReadHook(t *testing.T) {
	path := filepath.Join("testdata", "include.yaml")
	plain, err := Load(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	hooked, err := Load(path, Options{ReadFile: os.ReadFile})
	if err != nil || !reflect.DeepEqual(plain, hooked) || len(plain.Services) != 3 {
		t.Fatalf("plain=%+v hooked=%+v err=%v", plain, hooked, err)
	}
}

func TestReadHookSeesAllSources(t *testing.T) {
	for _, entry := range []string{"include.yaml", "extends.yaml"} {
		t.Run(entry, func(t *testing.T) {
			seen := map[string]bool{}
			counts := map[string]int{}
			_, err := Load(filepath.Join("testdata", entry), Options{ReadFile: func(path string) ([]byte, error) {
				seen[filepath.Base(path)] = true
				counts[filepath.Base(path)]++
				return os.ReadFile(path)
			}})
			if err != nil || !seen[entry] || !seen["base.yaml"] {
				t.Fatalf("seen=%v err=%v", seen, err)
			}
			if entry == "include.yaml" && !seen["other.yaml"] {
				t.Fatalf("include source missed: %v", seen)
			}
			for name, count := range counts {
				if count != 1 {
					t.Fatalf("source %s read %d times", name, count)
				}
			}
		})
	}
}

func TestReadHookRefusesInclude(t *testing.T) {
	for _, entry := range []string{"include.yaml", "extends.yaml"} {
		t.Run(entry, func(t *testing.T) {
			file, err := Load(filepath.Join("testdata", entry), Options{ReadFile: func(path string) ([]byte, error) {
				if filepath.Base(path) == "base.yaml" {
					return nil, errors.New("policy refused source")
				}
				return os.ReadFile(path)
			}})
			if err == nil || !strings.Contains(err.Error(), "policy refused source") || file != nil {
				t.Fatalf("file=%+v err=%v", file, err)
			}
		})
	}
}

func TestReadHookMissingInclude(t *testing.T) {
	file, err := Load(filepath.Join("testdata", "include.yaml"), Options{ReadFile: func(path string) ([]byte, error) {
		if filepath.Base(path) == "base.yaml" {
			return nil, os.ErrNotExist
		}
		return os.ReadFile(path)
	}})
	if err != nil || len(file.Warnings) != 1 || !strings.Contains(file.Warnings[0].Message, "included file is missing") {
		t.Fatalf("file=%+v err=%v", file, err)
	}
}
