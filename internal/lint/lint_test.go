package lint

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func scan(t *testing.T, files map[string]string) (Report, int) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	found, err := discover.Find(root, discover.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = found.Close() }()
	return Scan(found)
}

func findingsFor(report Report, rule string) []Finding {
	var result []Finding
	for _, finding := range report.Findings {
		if finding.Rule == rule {
			result = append(result, finding)
		}
	}
	return result
}

func TestRuleFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Rule, Bad, Good string
		Compose         bool
		Line            int
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		t.Run(fixture.Rule, func(t *testing.T) {
			name := "Dockerfile"
			if fixture.Compose {
				name = "compose.yaml"
			}
			for _, example := range []struct {
				name, content string
				count         int
			}{{"bad", fixture.Bad, 1}, {"good", fixture.Good, 0}} {
				t.Run(example.name, func(t *testing.T) {
					report, parsed := scan(t, map[string]string{name: example.content})
					findings := findingsFor(report, fixture.Rule)
					if !report.Complete || parsed != 1 || len(findings) != example.count {
						t.Fatalf("parsed=%d report=%+v", parsed, report)
					}
					if example.count > 0 && (findings[0].Line != fixture.Line || !strings.HasSuffix(findings[0].File, name)) {
						t.Fatalf("location=%+v", findings[0].Location)
					}
				})
			}
		})
	}
}

func TestRuleMetadata(t *testing.T) {
	want := []output.Severity{output.High, output.Info, output.Moderate, output.Moderate, output.Low, output.Low, output.Moderate, output.Low, output.Low, output.High}
	got := Rules()
	if len(got) != len(want) {
		t.Fatalf("rules=%+v", got)
	}
	for i, rule := range got {
		if rule.Severity != want[i] || rule.ID != "OCI"+strconv.Itoa(1001 + i)[1:] || rule.Message == "" || !strings.HasSuffix(rule.Documentation, strings.ToLower(rule.ID)) {
			t.Fatalf("rule=%+v", rule)
		}
	}
	got[0].Message = "changed"
	if Rules()[0].Message == "changed" {
		t.Fatal("metadata is mutable")
	}
}

func TestSuppressions(t *testing.T) {
	for _, tc := range []struct {
		name, comment string
		suppressed    int
		remaining     int
	}{
		{"named", "# upkeep-oci:ignore OCI001\n", 1, 1},
		{"different", "# upkeep-oci:ignore OCI007\n", 0, 2},
		{"several", "# upkeep-oci:ignore OCI001,OCI002 OCI003\n", 2, 0},
		{"two-lines", "# upkeep-oci:ignore OCI001 OCI003\n\n", 0, 2},
		{"not-comment", "ARG note=upkeep-oci:ignore\n", 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, _ := scan(t, map[string]string{"Dockerfile": tc.comment + "FROM alpine\n"})
			if report.Summary.Suppressed != tc.suppressed || len(report.Findings) != tc.remaining {
				t.Fatalf("report=%+v", report)
			}
			if tc.name == "named" && report.Findings[0].Rule != "OCI003" {
				t.Fatalf("wrong rule survived suppression: %+v", report.Findings)
			}
		})
	}
	for _, tc := range []struct {
		name, content string
	}{
		{"compose", "services:\n  app:\n    # upkeep-oci:ignore OCI010\n    image: app\n"},
		{"include", "include:\n  - ./base.yaml\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"compose.yaml": tc.content}
			if tc.name == "include" {
				files["base.yaml"] = "services:\n  app:\n    # upkeep-oci:ignore OCI010\n    image: app\n"
			}
			report, _ := scan(t, files)
			if !report.Complete || len(report.Findings) != 0 || report.Summary.Suppressed != 1 {
				t.Fatalf("report=%+v", report)
			}
		})
	}
}

func TestReviewRegressions(t *testing.T) {
	for _, tc := range []struct {
		name, content, rule string
		count               int
	}{
		{"redirect-middle", "RUN pip install >/dev/null --no-cache-dir wheel", "OCI008", 0},
		{"redirect-leading", "RUN >/tmp/pip.log pip install wheel", "OCI008", 1},
		{"redirect-fd", "RUN pip install 2>&1 --no-cache-dir wheel", "OCI008", 0},
		{"redirect-both", "RUN pip install &>/tmp/pip.log --no-cache-dir wheel", "OCI008", 0},
		{"cleanup-failure-only", "RUN apt-get update || rm -rf /var/lib/apt/lists/*", "OCI006", 1},
		{"cleanup-quoted-glob", "RUN apt-get update && rm -rf '/var/lib/apt/lists/*'", "OCI006", 1},
		{"cleanup-escaped-glob", "RUN apt-get update && rm -rf /var/lib/apt/lists/\\*", "OCI006", 1},
		{"cleanup-quoted-directory", "RUN apt-get update && rm -rf '/var/lib/apt/lists/'*", "OCI006", 0},
		{"cleanup-redirect-target", "RUN apt-get update && rm -rf '/var/lib/apt/lists/*' >/var/lib/apt/lists/*", "OCI006", 1},
		{"lockfile-renamed", "WORKDIR /app\nCOPY package-lock.json /backup/old-lock.json\nRUN npm install", "OCI009", 0},
		{"lockfile-away", "WORKDIR /app\nCOPY package-lock.json /backup/\nRUN npm install", "OCI009", 0},
		{"lockfile-existing-workdir", "WORKDIR /app\nCOPY package-lock.json /app\nRUN npm install", "OCI009", 1},
		{"lockfile-renamed-to-lock", "COPY lock.json package-lock.json\nRUN npm install", "OCI009", 1},
		{"lockfile-cd", "COPY package-lock.json /backup/\nRUN cd /backup && npm install", "OCI009", 1},
		{"lockfile-workdir", "COPY package-lock.json /backup/\nWORKDIR /backup\nRUN npm install", "OCI009", 1},
		{"lockfile-prefix", "COPY package-lock.json /backup/\nRUN npm --prefix /backup install", "OCI009", 1},
		{"pip-option-value", "RUN pip --timeout 30 install wheel", "OCI008", 1},
		{"npm-option-value", "COPY package-lock.json ./\nRUN npm install --omit dev", "OCI009", 1},
		{"npm-global", "COPY package-lock.json ./\nRUN npm install --global", "OCI009", 0},
		{"npm-global-false", "COPY package-lock.json ./\nRUN npm install --global --global=false", "OCI009", 1},
		{"npm-location-global", "COPY package-lock.json ./\nRUN npm install --location global", "OCI009", 0},
		{"ssh-user", "ADD deploy@internal.example:team/app.git /app/", "OCI007", 1},
		{"local-at", "ADD git@notes /data/", "OCI007", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\n" + tc.content + "\n"})
			if !report.Complete || len(findingsFor(report, tc.rule)) != tc.count {
				t.Fatalf("report=%+v", report)
			}
		})
	}
	for _, image := range []string{"alpine:latest@sha256:broken", "alpine:latest@sha256:" + strings.Repeat("x", 64), "alpine:latest@unknown:" + strings.Repeat("a", 64)} {
		report, _ := scan(t, map[string]string{"Dockerfile": "FROM " + image + "\nUSER app\n"})
		if len(findingsFor(report, "OCI001")) != 1 || len(findingsFor(report, "OCI002")) != 1 {
			t.Fatalf("invalid digest exempted image: %+v", report)
		}
	}
}

func TestFindingLimitKeepsEvaluation(t *testing.T) {
	report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\n" + strings.Repeat("RUN pip install wheel\n", MaxFindingsPerFile+1) + "ADD https://example.test/app /app\n# upkeep-oci:ignore OCI008\nRUN pip install wheel\n"})
	if report.Complete || len(report.Findings) != MaxFindingsPerFile || len(report.Unavailable) != 1 || report.Summary.Suppressed != 1 || report.Summary.Low != MaxFindingsPerFile || !report.Rejects(output.Moderate) {
		t.Fatalf("summary=%+v unavailable=%+v rejects=%v", report.Summary, report.Unavailable, report.Rejects(output.Moderate))
	}
}

func TestImageReferences(t *testing.T) {
	report, _ := scan(t, map[string]string{
		"Dockerfile":   "ARG BASE\nFROM ${BASE}\nCOPY --from=busybox:1 /bin /bin\nRUN --mount=from=helper:2,target=/mnt echo done\nUSER app\n",
		"compose.yaml": "services:\n  app:\n    image: ${IMAGE}\n  pinned:\n    image: app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  port:\n    image: registry.local:5000/app\n",
	})
	if !report.Complete || report.Summary.Skipped != 2 || report.Summary.High != 1 || report.Summary.Info != 2 || report.Summary.Total != 3 {
		t.Fatalf("report=%+v", report)
	}
}

func TestFindingBoundAndValues(t *testing.T) {
	report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\n" + strings.Repeat("ADD https://example.test/"+strings.Repeat("a", 300)+" /app\n", MaxFindingsPerFile+5)})
	if report.Complete || len(report.Findings) != MaxFindingsPerFile || report.Summary.Total != MaxFindingsPerFile || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "finding_limit" {
		t.Fatalf("findings=%d summary=%+v unavailable=%+v", len(report.Findings), report.Summary, report.Unavailable)
	}
	for _, finding := range report.Findings {
		if len(strings.TrimPrefix(finding.Message, rules[6].Message+": ")) != 200 || !strings.HasSuffix(finding.Message, "...") {
			t.Fatalf("message length=%d", len(finding.Message))
		}
	}
}

func TestShellCommands(t *testing.T) {
	for _, operator := range []string{"&&", ";", "|", "||", "&"} {
		t.Run(operator, func(t *testing.T) {
			report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\nRUN echo 'é && pip install hidden' " + operator + " pip install flask " + operator + " pip3 install requests\n"})
			findings := findingsFor(report, "OCI008")
			if !report.Complete || len(findings) != 1 || findings[0].Line != 3 {
				t.Fatalf("report=%+v", report)
			}
			commands := runCommands(&instructions.RunCommand{ShellDependantCmdLine: instructions.ShellDependantCmdLine{PrependShell: true, CmdLine: []string{"echo é " + operator + " pip install flask " + operator + " pip3 install requests"}}})
			if len(commands) != 3 || commands[1][0] != "pip" || commands[2][0] != "pip3" {
				t.Fatalf("commands=%v", commands)
			}
		})
	}
	for _, command := range []string{"echo 'pip install flask'", "echo ok && pip install 'broken", "echo ok > pip install flask", "echo $(broken", "# pip install flask"} {
		report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\nRUN " + command + "\n"})
		if !report.Complete || len(report.Findings) != 0 {
			t.Fatalf("command=%s report=%+v", command, report)
		}
	}
}

func TestShellNoExpansion(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	t.Setenv("UPKEEP_LINT_FLAG", "--no-cache-dir")
	line := "pip install $(touch " + marker + ") `touch " + marker + "` $UPKEEP_LINT_FLAG"
	commands := runCommands(&instructions.RunCommand{ShellDependantCmdLine: instructions.ShellDependantCmdLine{PrependShell: true, CmdLine: []string{line}}})
	want := [][]string{{"pip", "install", "$(touch " + marker + ")", "`touch " + marker + "`", "$UPKEEP_LINT_FLAG"}}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands=%v", commands)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("substitution executed: %v", err)
	}
	report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nUSER app\nRUN " + line + "\n"})
	if len(findingsFor(report, "OCI008")) != 1 {
		t.Fatalf("environment expanded: %+v", report)
	}
}

func TestStructuredRunAndPackages(t *testing.T) {
	for _, tc := range []struct {
		line, rule string
		count      int
	}{
		{`RUN ["pip", "install", "flask"]`, "OCI008", 1},
		{`RUN ["echo", "pip install flask"]`, "OCI008", 0},
		{`RUN ["echo", "&&", "pip", "install", "flask"]`, "OCI008", 0},
		{"RUN python3 -m pip install flask", "OCI008", 1},
		{"RUN X=1 /usr/bin/pip3 install flask", "OCI008", 1},
		{"RUN apt-get install -y gcc=1", "OCI004", 1},
		{"RUN apt-get install --no-install-recommends curl", "OCI004", 0},
		{"RUN echo apt-get install gcc", "OCI004", 0},
		{"RUN echo npm install", "OCI009", 0},
		{"RUN npm ci", "OCI009", 0},
		{"RUN npm install lodash", "OCI009", 0},
		{"RUN apt-get remove install gcc", "OCI004", 0},
		{"RUN apt-get remove install", "OCI005", 0},
		{"RUN pip uninstall install", "OCI008", 0},
		{"RUN pip install flask # --no-cache-dir", "OCI008", 1},
		{"RUN echo ok # comment && pip install flask", "OCI008", 0},
		{"RUN echo '# comment' && pip install flask", "OCI008", 1},
		{"RUN echo \\# comment && pip install flask", "OCI008", 1},
		{"RUN apt-get -o APT::Install-Recommends=false install gcc", "OCI004", 1},
		{"RUN rm -rf /var/lib/apt/lists/* && apt-get update", "OCI006", 1},
		{"RUN apt-get update && rm /var/lib/apt/lists/*", "OCI006", 1},
		{"RUN apt-get update && rm -rf /var/lib/apt/lists/*", "OCI006", 0},
		{"RUN apt-get update && find /var/lib/apt/lists -mindepth 1 -delete", "OCI006", 0},
		{"RUN apt-get update && find /var/lib/apt/lists/ -type f -delete", "OCI006", 0},
		{"RUN apt-get update && find /var/lib/apt/lists -name '*.lz4' -delete", "OCI006", 1},
		{"RUN apt-get update && find /var/lib/apt/lists -mindepth 2 -delete", "OCI006", 1},
		{"RUN apt-get update && find /var/lib/apt/lists -mindepth 1", "OCI006", 1},
		{"RUN apt-get update && find /tmp -mindepth 1 -delete", "OCI006", 1},
		{"RUN apt-get update && find -type f /var/lib/apt/lists -delete", "OCI006", 1},
		{"RUN apt-get update && find /var/lib/apt/lists -delete /var/lib/apt/lists", "OCI006", 1},
		{"RUN apt-get update || find /var/lib/apt/lists -mindepth 1 -delete", "OCI006", 1},
	} {
		report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\nCOPY npm-shrinkwrap.json ./\n" + tc.line + "\nUSER app\n"})
		findings := findingsFor(report, tc.rule)
		if len(findings) != tc.count || (tc.count > 0 && findings[0].Line != 3) {
			t.Fatalf("line=%s report=%+v", tc.line, report)
		}
	}
}

func TestGateThresholds(t *testing.T) {
	severities := []output.Severity{output.Critical, output.High, output.Moderate, output.Low, output.Info}
	for _, threshold := range severities {
		if (Report{}).Rejects(threshold) {
			t.Fatalf("empty report rejected: %s", threshold)
		}
		for _, severity := range severities {
			report := Report{Findings: []Finding{{Severity: severity}}}
			if report.Rejects(threshold) != (severity.Rank() >= threshold.Rank()) {
				t.Fatalf("threshold=%s severity=%s", threshold, severity)
			}
		}
	}
}

func TestOfflineImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			if slices.Contains([]string{"net/http", "os/exec"}, value) {
				t.Errorf("%s imports forbidden package %s", name, value)
			}
		}
	}
}

func TestLongRunIsLinear(t *testing.T) {
	for name, text := range map[string]string{
		"operators":    strings.Repeat("true && ", 30_000) + "pip install wheel",
		"quoted word":  "echo '" + strings.Repeat("x", 250_000) + "' && pip install wheel",
		"substitution": "echo $(" + strings.Repeat("a ", 120_000) + ") && pip install wheel",
		"redirections": strings.Repeat("true 2>/dev/null; ", 13_000) + "pip install wheel",
	} {
		run := &instructions.RunCommand{}
		run.PrependShell, run.CmdLine = true, []string{text}
		start := time.Now()
		commands := parsedCommands(run)
		// Quadratic splitting took over five seconds at this size and this takes milliseconds.
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("%s took %s", name, elapsed)
		}
		if len(commands) == 0 || !slices.Equal(commands[len(commands)-1].args, []string{"pip", "install", "wheel"}) {
			t.Errorf("%s: last command not read from %d commands", name, len(commands))
		}
	}
}

func TestRunLengthLimit(t *testing.T) {
	tail := " && pip install wheel"
	// The sizes are the documented limit, written out so that changing the constant fails here.
	for size, want := range map[int]int{262144: 1, 262145: 0} {
		line := "RUN echo " + strings.Repeat("x", size-len("echo ")-len(tail)) + tail
		// The Dockerfile parser limits a physical line, so the instruction is continued.
		chunk := strings.Repeat("x", 64)
		line = strings.ReplaceAll(line, chunk, chunk+"\\\n")
		report, _ := scan(t, map[string]string{"Dockerfile": "FROM scratch\n" + line + "\nUSER app\n"})
		if got := len(findingsFor(report, "OCI008")); got != want {
			t.Errorf("size=%d findings=%d want %d unavailable=%+v", size, got, want, report.Unavailable)
		}
	}
}
