class Dockwall < Formula
  include Language::Python::Virtualenv

  desc "What UFW says vs what Docker actually published"
  homepage "https://github.com/Jani-shiv/dockwall"
  url "https://files.pythonhosted.org/packages/source/d/dockwall/dockwall-0.3.0.tar.gz"
  sha256 "d809aff470650879fa4117ee4acdbcbc0c373732ebd1fa25eaf3ff63eef4f1bb"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "dockwall #{version}", shell_output("#{bin}/dockwall --version")
  end
end
