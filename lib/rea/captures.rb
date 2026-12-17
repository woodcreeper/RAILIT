# frozen_string_literal: true

module Rea
  module Captures
    NAMES = %w[compare_web_screenshots inspect_playwright_trace inspect_web_network_capture].freeze
    DESCRIPTIONS = {
      "compare_web_screenshots" => "Measure pixel differences and changed regions in two non-interlaced 8-bit RGB or RGBA PNGs up to 4,194,304 pixels each. Numeric output only.",
      "inspect_playwright_trace" => "Inventory event metadata from a local Playwright v10 trace ZIP offline. Excludes resource contents, action arguments, replay and analysis views.",
      "inspect_web_network_capture" => "Read methods, status codes, timings and sizes from a local HAR 1.2 file. Excludes URLs, headers, bodies and protobuf decoding."
    }.freeze

    def self.call(name, args)
      case name
      when "compare_web_screenshots" then Screenshots.new(args).compare
      when "inspect_playwright_trace" then Trace.new(args).inspect_file
      when "inspect_web_network_capture" then Har.new(args).inspect_file
      else raise Error, "Unsupported offline capture."
      end
    end

    def self.integer(value, range)
      raise Error, "Expected an integer in #{range}." unless value.is_a?(Integer) && range.cover?(value)
      value
    end
  end
end

require_relative "captures/screenshots"
require_relative "captures/har"
require_relative "captures/trace"
