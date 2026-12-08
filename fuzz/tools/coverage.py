import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def snapshot_inputs(repo, target, destination):
    counts = {"seeds": 0, "corpus": 0, "unique": 0}
    for source in ("seeds", "corpus"):
        directory = repo / "fuzz" / source / target
        try:
            mode = directory.stat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(mode):
            raise ValueError(f"input source is not a directory: {directory}")
        for entry in sorted(directory.iterdir()):
            mode = entry.stat().st_mode
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise ValueError(f"input is not a regular file: {entry}")
            digest = hashlib.sha256()
            staging = destination / ".input"
            with entry.open("rb") as original, staging.open("wb") as copy:
                for chunk in iter(lambda: original.read(1024 * 1024), b""):
                    digest.update(chunk)
                    copy.write(chunk)
            name = destination / digest.hexdigest()
            if name.exists():
                staging.unlink()
            else:
                staging.replace(name)
                counts["unique"] += 1
            counts[source] += 1
    if counts["unique"] == 0:
        raise ValueError("no readable input files in seeds or accumulated corpus")
    return counts


def remove_generated(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


class CoverageRun:
    def __init__(self, repo, args):
        self.repo = repo.resolve()
        self.args = args
        self.output = self.repo / "fuzz" / "coverage"
        self.build = self.repo / "fuzz" / "target" / "coverage"
        self.summary = {
            "format": "vectis-fuzz-coverage-v1",
            "status": "running",
            "toolchain": args.toolchain,
            "triple": args.triple,
            "timeout_seconds": args.timeout,
            "targets": {name: {"status": "not_run"} for name in args.targets},
            "combined": {"status": "not_generated"},
        }

    def capture(self, *command):
        return subprocess.check_output(command, cwd=self.repo, text=True).strip()

    def command(self, arguments, log, output=None):
        with log.open("ab") as diagnostics:
            if output is None:
                subprocess.run(arguments, cwd=self.repo, stdout=diagnostics,
                               stderr=subprocess.STDOUT, check=True)
            else:
                with output.open("wb") as result:
                    subprocess.run(arguments, cwd=self.repo, stdout=result,
                                   stderr=diagnostics, check=True)

    def prepare(self):
        if self.output.is_symlink():
            raise ValueError("coverage output directory must not be a symlink")
        self.output.mkdir(parents=True, exist_ok=True)
        remove_generated(self.output / "combined")
        for target in self.args.targets:
            remove_generated(self.output / target)
        self.write_summary()
        self.summary["commit"] = self.capture("git", "rev-parse", "HEAD")
        self.summary["dirty"] = bool(self.capture("git", "status", "--porcelain"))
        self.summary["rustc"] = self.capture("rustc", "-vV")
        self.summary["cargo_fuzz"] = self.capture("cargo", "fuzz", "--version")
        host = next(line.removeprefix("host: ")
                    for line in self.summary["rustc"].splitlines() if line.startswith("host: "))
        sysroot = Path(self.capture("rustc", "--print", "sysroot"))
        self.llvm = sysroot / "lib" / "rustlib" / host / "bin"
        for name in ("llvm-cov", "llvm-profdata"):
            tool = self.llvm / name
            if not tool.is_file() or not os.access(tool, os.X_OK):
                raise ValueError(f"missing {name} in selected toolchain; install with: "
                                 f"rustup component add llvm-tools-preview --toolchain {self.args.toolchain}")
            self.summary[name] = self.capture(str(tool), "--version")
        self.sources = sorted(str(path.resolve()) for path in (self.repo / "src").rglob("*.rs")
                              if path.is_file())
        if not self.sources:
            raise ValueError("no production Rust source files found")

    def report(self, directory, profile, binaries):
        log = directory / "coverage.log"
        objects = [str(binaries[0])]
        for binary in binaries[1:]:
            objects.extend(["--object", str(binary)])
        base = objects + [f"--instr-profile={profile}"]
        sources = ["--sources", *self.sources]
        with tempfile.TemporaryDirectory(prefix=".report-", dir=directory) as temporary:
            staging = Path(temporary) / "report"
            staging.mkdir()
            self.command([str(self.llvm / "llvm-cov"), "report", *base, *sources], log,
                         staging / "report.txt")
            self.command([str(self.llvm / "llvm-cov"), "export", *base,
                          "--skip-functions", "--skip-expansions", *sources], log,
                         staging / "coverage.json")
            exported = json.loads((staging / "coverage.json").read_text(encoding="utf-8"))
            data = exported["data"]
            allowed = set(self.sources)
            if len(data) != 1 or not data[0]["files"]:
                raise ValueError("coverage export contains no production source data")
            if any(str(Path(file["filename"]).resolve()) not in allowed for file in data[0]["files"]):
                raise ValueError("coverage export includes files outside production sources")
            metrics = {name: data[0]["totals"][name] for name in ("functions", "lines", "regions")}
            for metric in metrics.values():
                if not (0 <= metric["covered"] <= metric["count"] and metric["count"] > 0
                        and 0 <= metric["percent"] <= 100):
                    raise ValueError("invalid coverage totals")
            self.command([str(self.llvm / "llvm-cov"), "show", *base, "--format=html",
                          f"--output-dir={staging / 'html'}", "--show-line-counts-or-regions",
                          *sources], log)
            if not (staging / "html" / "index.html").stat().st_size:
                raise ValueError("HTML coverage report is empty")
            staging.replace(directory / "report")
        return {"metrics": metrics, "report": str((directory / "report").relative_to(self.repo))}

    def measure(self, target, result):
        directory = self.output / target
        directory.mkdir()
        (directory / "coverage.log").touch()
        result["log"] = str((directory / "coverage.log").relative_to(self.repo))
        with tempfile.TemporaryDirectory(prefix=".inputs-", dir=self.output) as temporary:
            result["inputs"] = snapshot_inputs(self.repo, target, Path(temporary))
            self.command(["cargo", "fuzz", "coverage", "--target", self.args.triple,
                          "--target-dir", str(self.build), "--llvm-path", str(self.llvm),
                          "-j", "1", target, temporary, "--", f"-timeout={self.args.timeout}"],
                         directory / "coverage.log")
        profile = directory / "coverage.profdata"
        binary = self.build / self.args.triple / "release" / target
        if not profile.is_file() or not profile.stat().st_size or not binary.is_file():
            raise ValueError("coverage profile or instrumented binary is missing")
        result.update(self.report(directory, profile, [binary]))
        return profile, binary

    def combine(self, measured):
        self.summary["combined"] = {"status": "failed"}
        directory = self.output / "combined"
        directory.mkdir()
        profile = directory / "coverage.profdata"
        self.command([str(self.llvm / "llvm-profdata"), "merge", "-sparse", "--failure-mode=any",
                      *(str(item[0]) for item in measured), "-o", str(profile)],
                     directory / "coverage.log")
        result = self.report(directory, profile, [item[1] for item in measured])
        self.summary["combined"] = {"status": "passed", **result}

    def run(self):
        try:
            self.prepare()
            measured = []
            for target, result in self.summary["targets"].items():
                print(f"[{target}] measuring corpus coverage", flush=True)
                try:
                    measured.append(self.measure(target, result))
                    result["status"] = "passed"
                    print(f"[{target}] OK: {result['report']}/html/index.html", flush=True)
                except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
                    result.update(status="failed", error=str(error))
                    print(f"[{target}] ERROR: {error}", file=sys.stderr, flush=True)
                    if not self.args.keep_going:
                        break
            if all(item["status"] == "passed" for item in self.summary["targets"].values()):
                self.combine(measured)
                self.summary["status"] = "passed"
            else:
                self.summary["status"] = "failed"
        except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration, subprocess.SubprocessError) as error:
            self.summary.update(status="failed", error=str(error))
            print(f"coverage ERROR: {error}", file=sys.stderr, flush=True)
        try:
            self.write_summary()
        except (OSError, ValueError) as error:
            print(f"could not write coverage summary: {error}", file=sys.stderr)
            return 1
        passed = sum(item["status"] == "passed" for item in self.summary["targets"].values())
        failed = sum(item["status"] == "failed" for item in self.summary["targets"].values())
        print(f"cargo-fuzz coverage: status={self.summary['status']} passed={passed} failed={failed} "
              f"skipped={len(self.args.targets) - passed - failed} total={len(self.args.targets)}")
        print(f"Summary: {self.output / 'summary.json'}")
        return 0 if self.summary["status"] == "passed" else 1

    def write_summary(self):
        if self.output.is_symlink():
            raise ValueError("coverage output directory must not be a symlink")
        self.output.mkdir(parents=True, exist_ok=True)
        temporary = self.output / "summary.json.tmp"
        temporary.write_text(json.dumps(self.summary, indent=2) + "\n", encoding="utf-8")
        temporary.replace(self.output / "summary.json")


def main():
    parser = argparse.ArgumentParser(description="Measure existing native fuzz corpus coverage.")
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--triple", required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--keep-going", type=int, choices=(0, 1), required=True)
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()
    if args.timeout < 1 or len(set(args.targets)) != len(args.targets) or any(
            not re.fullmatch(r"fuzz_[a-z0-9_]+", name) for name in args.targets):
        parser.error("positive timeout and unique fuzz target names are required")
    return CoverageRun(Path(__file__).resolve().parents[2], args).run()


if __name__ == "__main__":
    sys.exit(main())
