import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("fuzz_coverage_under_test", ROOT / "fuzz/tools/coverage.py")
COVERAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COVERAGE)

MOCK = r'''
import hashlib, json, os, sys
from pathlib import Path
tool = Path(sys.argv[0]).name
args = sys.argv[1:]
repo = Path.cwd()
entry = {"tool": tool, "args": args, "cwd": str(repo)}
target = next((arg for arg in args if arg.startswith("fuzz_")), "")
if tool == "cargo" and args[:2] == ["fuzz", "coverage"]:
    inputs = Path(args[args.index(target) + 1])
    entry["inputs"] = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs.iterdir()}
    entry["stale"] = (repo / "fuzz/coverage" / target / "raw/stale.profraw").exists()
    if os.environ.get("MOCK_BLOCK_SUMMARY"):
        (repo / "fuzz/coverage/summary.json.tmp").mkdir(exist_ok=True)
with open(os.environ["MOCK_LOG"], "a") as log:
    log.write(json.dumps(entry) + "\n")
operation = ":".join([tool, args[0] if args else "", target])
if os.environ.get("MOCK_FAIL") in (operation, tool + ":" + (args[0] if args else "")):
    sys.exit(23)
if tool == "rustup":
    print(Path(os.environ["MOCK_TOOLS"]) / "cargo")
elif tool == "rustc":
    if args == ["--print", "sysroot"]:
        print(os.environ["MOCK_SYSROOT"])
    else:
        print("rustc synthetic-nightly\nhost: aarch64-apple-darwin")
elif tool == "git":
    print("synthetic-commit" if args[0] == "rev-parse" else " M fixture")
elif tool == "cargo":
    if args[:2] == ["fuzz", "coverage"]:
        output = repo / "fuzz/coverage" / target
        (output / "raw").mkdir(parents=True)
        (output / "raw/current.profraw").write_bytes(b"current")
        (output / "coverage.profdata").write_bytes(b"profile")
        binary = Path(args[args.index("--target-dir") + 1]) / args[args.index("--target") + 1] / "release" / target
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"binary")
        binary.chmod(0o700)
    else:
        print("cargo-fuzz synthetic")
elif tool == "llvm-profdata":
    if "--version" in args:
        print("LLVM synthetic")
    else:
        Path(args[args.index("-o") + 1]).write_bytes(b"merged")
elif tool == "llvm-cov":
    if "--version" in args:
        print("LLVM synthetic")
    elif args[0] == "report":
        print("Filename Regions Functions Lines\nTOTAL 2 2 2")
    elif args[0] == "export":
        sources = args[args.index("--sources") + 1:]
        if os.environ.get("MOCK_OUTSIDE_EXPORT"):
            sources = [str(repo / "dependency/src/lib.rs")]
        covered = 2 if "--object" in args else 1
        metric = {"count": 2, "covered": covered, "percent": covered * 50}
        if os.environ.get("MOCK_BAD_EXPORT"):
            print("{}")
        else:
            print(json.dumps({"data": [{"files": [{"filename": path} for path in sources],
                                       "totals": {name: metric for name in ["functions", "lines", "regions"]}}]}))
    elif args[0] == "show":
        output = Path(next(arg.split("=", 1)[1] for arg in args if arg.startswith("--output-dir=")))
        output.mkdir(parents=True)
        (output / "index.html").write_text("<html>coverage</html>")
'''


class CoverageRunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.repo = self.base / "repo with spaces"
        (self.repo / "fuzz/tools").mkdir(parents=True)
        shutil.copyfile(ROOT / "tests_cargo-fuzz.sh", self.repo / "tests_cargo-fuzz.sh")
        shutil.copyfile(ROOT / "fuzz/tools/coverage.py", self.repo / "fuzz/tools/coverage.py")
        (self.repo / "src").mkdir()
        (self.repo / "src/example.rs").write_text("pub fn fixture() {}\n")
        runner = (ROOT / "tests_cargo-fuzz.sh").read_text()
        self.targets = re.findall(r"^  (fuzz_[a-z0-9_]+)$", runner, re.MULTILINE)
        for target in self.targets:
            self.seed(target, b"fixture")
        self.tools = self.base / "tools"
        self.tools.mkdir()
        self.sysroot = self.base / "sysroot"
        self.llvm = self.sysroot / "lib/rustlib/aarch64-apple-darwin/bin"
        self.llvm.mkdir(parents=True)
        for name in ("rustup", "rustc", "cargo", "git", "llvm-cov", "llvm-profdata"):
            path = (self.llvm if name.startswith("llvm-") else self.tools) / name
            path.write_text(f"#!{Path(sys.executable).resolve()}\n" + MOCK)
            path.chmod(0o700)
        for name in ("dirname", "awk", "cp", "mkdir"):
            (self.tools / name).symlink_to(shutil.which(name))
        (self.tools / "python3").symlink_to(Path(sys.executable).resolve())
        self.log = self.base / "commands.jsonl"
        self.env = {key: value for key, value in os.environ.items()
                    if key not in ("RUNS", "MAX_TOTAL_TIME", "TOOLCHAIN", "FUZZ_TRIPLE", "KEEP_GOING",
                                   "MINIMIZE", "SEEDS_ONLY", "INCLUDE_SLOW", "EXPECTED_TARGETS", "PER_INPUT_TIMEOUT")}
        self.env.update(PATH=str(self.tools), HOME=str(self.base), MOCK_LOG=str(self.log),
                        MOCK_TOOLS=str(self.tools), MOCK_SYSROOT=str(self.sysroot))

    def seed(self, target, content, source="seeds", name="fixture"):
        directory = self.repo / "fuzz" / source / target
        directory.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(content)

    def invoke(self, *arguments, **environment):
        return subprocess.run(["/bin/bash", str(self.repo / "tests_cargo-fuzz.sh"), *arguments],
                              cwd=self.base, env={**self.env, **environment}, capture_output=True, text=True)

    def entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def summary(self):
        return json.loads((self.repo / "fuzz/coverage/summary.json").read_text())

    def test_single_target_preserves_inputs_and_ignores_campaign_budgets(self):
        target = "fuzz_message_inputs"
        self.seed(target, b"different", "corpus")
        self.seed(target, b"fixture", "corpus", "duplicate")
        originals = [path for source in ("seeds", "corpus")
                     for path in (self.repo / "fuzz" / source).rglob("*") if path.is_file()]
        before = {str(path): path.read_bytes() for path in originals}
        result = self.invoke("--coverage", "--target", target, RUNS="invalid", MAX_TOTAL_TIME="invalid",
                             TOOLCHAIN="nightly-fixture", PER_INPUT_TIMEOUT="9",
                             FUZZ_TRIPLE="x86_64-unknown-linux-gnu")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = self.summary()
        self.assertEqual(summary["targets"][target]["inputs"], {"seeds": 1, "corpus": 2, "unique": 2})
        self.assertEqual(summary["toolchain"], "nightly-fixture")
        self.assertEqual(summary["triple"], "x86_64-unknown-linux-gnu")
        self.assertEqual(summary["commit"], "synthetic-commit")
        self.assertTrue(summary["dirty"])
        calls = [item for item in self.entries() if item["tool"] == "cargo" and item["args"][:2] == ["fuzz", "coverage"]]
        self.assertEqual(len(calls), 1)
        args = calls[0]["args"]
        self.assertEqual(args[-2:], ["--", "-timeout=9"])
        self.assertEqual(args[args.index("-j") + 1], "1")
        self.assertEqual(len(calls[0]["inputs"]), 2)
        self.assertTrue(all(name == digest for name, digest in calls[0]["inputs"].items()))
        self.assertEqual(before, {str(path): path.read_bytes() for path in originals})
        self.assertFalse(any("cmin" in item["args"] or "run" in item["args"] for item in self.entries()))
        self.assertFalse(list((self.repo / "fuzz/coverage").glob(".inputs-*")))

    def test_selection_and_consolidation_use_only_current_targets(self):
        result = self.invoke("--coverage", INCLUDE_SLOW="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = self.summary()
        self.assertEqual(len(summary["targets"]), 23)
        self.assertTrue(all(item["status"] == "passed" for item in summary["targets"].values()))
        self.assertEqual(summary["combined"]["metrics"]["lines"]["covered"], 2)
        merges = [item for item in self.entries() if item["tool"] == "llvm-profdata" and item["args"][0] == "merge"]
        self.assertEqual(len(merges), 1)
        self.assertEqual(sum(arg.endswith(".profdata") for arg in merges[0]["args"]), 24)
        processing = [item for item in self.entries()
                      if "inputs" in item or item["tool"] in ("llvm-cov", "llvm-profdata", "git")]
        self.assertTrue(all(item["cwd"] == str(self.repo) for item in processing))

    def test_all_27_targets_match_manifest(self):
        names = re.findall(r'^name = "(fuzz_[a-z0-9_]+)"$', (ROOT / "fuzz/Cargo.toml").read_text(), re.MULTILINE)
        self.assertEqual(set(self.targets), set(names))
        self.assertEqual(len(self.targets), 27)
        result = self.invoke("--coverage")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.summary()["targets"]), 27)

    def test_invalid_options_fail_before_any_tool_is_called(self):
        for args, env in [(["--target", "fuzz_message_inputs"], {}), (["--coverage", "--target"], {}),
                          (["--coverage", "--target", "unknown"], {}), (["--unknown"], {}),
                          (["--coverage"], {"MINIMIZE": "1"}), (["--coverage"], {"SEEDS_ONLY": "1"}),
                          (["--coverage", "--target", "fuzz_fpe_roundtrip"], {"INCLUDE_SLOW": "0"})]:
            with self.subTest(args=args, env=env):
                self.assertNotEqual(self.invoke(*args, **env).returncode, 0)
                self.assertFalse(self.entries())

    def test_missing_bundled_llvm_does_not_use_path_fallback(self):
        (self.llvm / "llvm-cov").rename(self.tools / "llvm-cov")
        result = self.invoke("--coverage", "--target", "fuzz_message_inputs")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rustup component add llvm-tools-preview", result.stderr)
        self.assertEqual(self.summary()["status"], "failed")
        self.assertFalse(any(item["tool"] == "llvm-cov" for item in self.entries()))

    def test_missing_python_is_reported_before_coverage(self):
        (self.tools / "python3").unlink()
        result = self.invoke("--coverage")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Python 3 is required", result.stderr)
        self.assertFalse(any(item["args"][:2] == ["fuzz", "coverage"] for item in self.entries()))

    def test_stale_profiles_are_removed_and_other_targets_are_not_merged(self):
        output = self.repo / "fuzz/coverage"
        for name in ("combined", "fuzz_message_inputs", "fuzz_validation"):
            (output / name / "raw").mkdir(parents=True)
            (output / name / "raw/stale.profraw").write_bytes(b"stale")
        result = self.invoke("--coverage", "--target", "fuzz_message_inputs")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((output / "fuzz_validation/raw/stale.profraw").exists())
        self.assertFalse((output / "combined/raw/stale.profraw").exists())
        calls = [entry for entry in self.entries() if "inputs" in entry]
        self.assertFalse(calls[0]["stale"])
        self.assertNotIn("fuzz_validation", json.dumps(self.summary()))

    def test_fail_fast_and_keep_going_never_publish_partial_combined_reports(self):
        for keep_going in ("0", "1"):
            with self.subTest(keep_going=keep_going):
                result = self.invoke("--coverage", INCLUDE_SLOW="0", KEEP_GOING=keep_going,
                                     MOCK_FAIL="cargo:fuzz:fuzz_canonical_json")
                self.assertNotEqual(result.returncode, 0)
                summary = self.summary()
                self.assertEqual(summary["status"], "failed")
                self.assertEqual(summary["targets"]["fuzz_canonical_json"]["status"], "failed")
                self.assertEqual(summary["targets"]["fuzz_sign_input"]["status"],
                                 "not_run" if keep_going == "0" else "passed")
                self.assertEqual(summary["combined"]["status"], "not_generated")
                self.assertFalse((self.repo / "fuzz/coverage/combined").exists())

    def test_processing_failures_are_not_success(self):
        for environment in ({"MOCK_FAIL": "llvm-cov:report"}, {"MOCK_FAIL": "llvm-cov:show"},
                            {"MOCK_BAD_EXPORT": "1"}, {"MOCK_FAIL": "llvm-profdata:merge"},
                            {"MOCK_OUTSIDE_EXPORT": "1"}):
            with self.subTest(environment=environment):
                result = self.invoke("--coverage", "--target", "fuzz_message_inputs", **environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.summary()["status"], "failed")
                self.assertFalse((self.repo / "fuzz/coverage/combined/report/html/index.html").exists())

    def test_missing_inputs_are_reported_as_a_target_failure(self):
        shutil.rmtree(self.repo / "fuzz/seeds/fuzz_message_inputs")
        result = self.invoke("--coverage", "--target", "fuzz_message_inputs")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.summary()["targets"]["fuzz_message_inputs"]["status"], "failed")
        self.assertIn("no readable input", result.stderr)

    def test_summary_write_failure_is_visible_and_never_leaves_a_passed_summary(self):
        result = self.invoke("--coverage", "--target", "fuzz_message_inputs", MOCK_BLOCK_SUMMARY="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not write coverage summary", result.stderr)
        self.assertEqual(self.summary()["status"], "running")

    def test_non_coverage_modes_preserve_the_existing_commands(self):
        for environment, operation in (({}, "run"), ({"SEEDS_ONLY": "1"}, "run"), ({"MINIMIZE": "1"}, "cmin")):
            with self.subTest(environment=environment):
                self.log.unlink(missing_ok=True)
                result = self.invoke(INCLUDE_SLOW="0", **environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = [item for item in self.entries() if item["args"][:2] == ["fuzz", operation]]
                self.assertEqual(len(calls), 23)
                if not environment:
                    self.assertIn("-runs=20000", calls[0]["args"])


class InputSnapshotTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.destination = self.repo / "snapshot"
        self.destination.mkdir()

    def test_seeds_or_corpus_alone_and_empty_inputs_are_supported(self):
        for source in ("seeds", "corpus"):
            with self.subTest(source=source):
                original = self.repo / "fuzz" / source / "fuzz_fixture"
                original.mkdir(parents=True)
                (original / "empty").write_bytes(b"")
                result = COVERAGE.snapshot_inputs(self.repo, "fuzz_fixture", self.destination)
                self.assertEqual(result["unique"], 1)
                self.assertEqual((self.destination / hashlib.sha256(b"").hexdigest()).read_bytes(), b"")
                shutil.rmtree(self.repo / "fuzz")
                for file in self.destination.iterdir():
                    file.unlink()

    def test_missing_inputs_fail_instead_of_creating_an_empty_success(self):
        with self.assertRaisesRegex(ValueError, "no readable input"):
            COVERAGE.snapshot_inputs(self.repo, "fuzz_fixture", self.destination)

    def test_read_errors_propagate(self):
        directory = self.repo / "fuzz/seeds/fuzz_fixture"
        directory.mkdir(parents=True)
        (directory / "unreadable").write_bytes(b"fixture")
        original = Path.open

        def fail_read(path, *args, **kwargs):
            if path.name == "unreadable":
                raise PermissionError("synthetic read failure")
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", fail_read), self.assertRaises(PermissionError):
            COVERAGE.snapshot_inputs(self.repo, "fuzz_fixture", self.destination)


if __name__ == "__main__":
    unittest.main()
