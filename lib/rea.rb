require "digest/sha2"
require "json"
require_relative "rea/version"

module Rea
  class Error < StandardError; end

  def self.path(value)
    raise Error, "Choose a local file or directory." unless value.is_a?(String) && !value.empty? && !value.include?("\0")
    return File.expand_path(value) if File::ALT_SEPARATOR
    path = value.start_with?("/") ? value : File.join(Dir.pwd, value)
    parts = path.split("/").reject { |part| part.empty? || part == "." }
    suffix = "/" if path.end_with?("/", "/.") && parts.any?
    "/#{parts.join("/")}#{suffix}"
  end

  def self.read(path, limit: 64 << 20)
    raise Error, "Expected a regular file." unless File.file?(path)
    File.open(path, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
      raise Error, "Expected a regular file." unless io.stat.file?
      size = io.stat.size
      raise Error, "File exceeds #{limit} bytes." if size > limit
      data = io.binmode.read(size + 1) || "".b
      raise Error, "File changed while reading." unless data.bytesize == size
      data
    end
  end

  def self.json(text)
    JSON.parse(text)
  rescue JSON::ParserError
    raise Error, "Invalid JSON document."
  end
end

require_relative "rea/evidence"
require_relative "rea/entropy"
require_relative "rea/archive"
require_relative "rea/native"
require_relative "rea/inventory"
require_relative "rea/javascript"
require_relative "rea/database"
require_relative "rea/inspection"
require_relative "rea/analysis"
require_relative "rea/extraction"
require_relative "rea/formats"
require_relative "rea/views"
require_relative "rea/plist"
require_relative "rea/target"
require_relative "rea/file_strings"
require_relative "rea/settings"
require_relative "rea/apple"
require_relative "rea/packages"
require_relative "rea/captures"
require_relative "rea/darwin"
require_relative "rea/wasm"
require_relative "rea/pe"
require_relative "rea/electron"
require_relative "rea/elf_tools"
require_relative "rea/clients"
require_relative "rea/devicetree"
require_relative "rea/desktop"
require_relative "rea/export_shapes"
require_relative "rea/semantics"
require_relative "rea/rust"
require_relative "rea/go_build"
require_relative "rea/shortcut"
require_relative "rea/families"
require_relative "rea/changes"
require_relative "rea/v8_cache"
require_relative "rea/kernel_module"
require_relative "rea/baml"
require_relative "rea/reconstruction"
require_relative "rea/verification"
require_relative "rea/ledger"
require_relative "rea/python_pyc"
require_relative "rea/labview"
require_relative "rea/source_map"
require_relative "rea/module_imports"
require_relative "rea/web_script"
require_relative "rea/web_export"
require_relative "rea/apple_graph"
require_relative "rea/guidance"
require_relative "rea/image"
require_relative "rea/navigation"
require_relative "rea/session"
require_relative "rea/discovery"
