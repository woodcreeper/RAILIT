require "digest/sha2"
require "json"

module Rea
  VERSION = "0.1.0"
  class Error < StandardError; end

  def self.path(value)
    raise Error, "Choose a local file or directory." unless value.is_a?(String) && !value.empty? && !value.include?("\0")
    File.expand_path(value)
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
require_relative "rea/analysis"
require_relative "rea/views"
require_relative "rea/session"
require_relative "rea/discovery"
