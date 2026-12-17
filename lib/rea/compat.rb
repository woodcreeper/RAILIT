require "json"
require "open3"

module Rea
  module Compat
    REVISION = "9dbeed6bccef36703e9bfb9838f77d4bfb13997d"
    CONFIG = File.expand_path("../../tmp/rea-compat.json", __dir__)

    def self.check(root)
      head, status = Open3.capture2("git", "-C", root, "rev-parse", "HEAD")
      abort "Expected a checkout of REA at #{REVISION}." unless status.success? && head.strip == REVISION
      abort "Build REA first. See docs/compatibility.md." unless File.file?(File.join(root, "dist/mcp-catalog.json"))
      File.join(root, "scripts/rea.mjs")
    end

    def self.link(root)
      require "fileutils"
      root = File.realpath(root)
      entrypoint = check(root)
      node, status = Open3.capture2("node", "-p", "process.execPath")
      abort "Choose a supported Node runtime." unless status.success? && system(node.strip, entrypoint, "--version")
      FileUtils.mkdir_p(File.dirname(CONFIG))
      File.write(CONFIG, JSON.generate(node: node.strip, root: root), perm: 0o600)
      puts "Linked #{root} for bin/rea --compat"
    end

    def self.run(argv)
      node, root = JSON.parse(File.read(CONFIG)).values_at("node", "root")
      exec({ "PATH" => [File.dirname(node), ENV["PATH"]].join(File::PATH_SEPARATOR) }, node, check(root), *argv)
    rescue Errno::ENOENT, JSON::ParserError
      abort "Link a trusted REA checkout with bin/link-rea first. See docs/compatibility.md."
    end
  end
end
