#!/usr/bin/env bash
# Print the Homebrew formula for a release.
# Usage: scripts/formula.sh VERSION ARM64_SHA256 AMD64_SHA256
set -euo pipefail

version="${1:?version, like 0.1.0}"
arm_sha="${2:?arm64 sha256}"
intel_sha="${3:?amd64 sha256}"
base="https://github.com/sidpremkumar/cpass/releases/download/v${version}"

cat <<EOF
class Cpass < Formula
  desc "Secrets as environment variables, synced through iCloud Drive"
  homepage "https://github.com/sidpremkumar/cpass"
  version "${version}"
  license "MIT"

  depends_on :macos

  on_arm do
    url "${base}/cpass_${version}_darwin_arm64.tar.gz"
    sha256 "${arm_sha}"
  end

  on_intel do
    url "${base}/cpass_${version}_darwin_amd64.tar.gz"
    sha256 "${intel_sha}"
  end

  def install
    bin.install "cpass"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cpass version")
  end
end
EOF
