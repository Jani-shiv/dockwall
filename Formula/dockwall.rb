class Dockwall < Formula
  include Language::Python::Virtualenv

  desc "What UFW says vs what Docker actually published"
  homepage "https://github.com/Jani-shiv/dockwall"
  url "https://files.pythonhosted.org/packages/source/d/dockwall/dockwall-0.3.0.tar.gz"
  # TODO-after-release: replace with the real sha256 of the 0.3.0 sdist
  # from PyPI (see docs/homebrew.md). Do not publish the tap with this
  # placeholder.
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "dockwall #{version}", shell_output("#{bin}/dockwall --version")
  end
end
