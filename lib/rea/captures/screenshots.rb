# frozen_string_literal: true

require "base64"

module Rea
  module Captures
    class Screenshots
      LIMITATIONS = [
        "Pixel comparison does not perform OCR, semantic layout analysis, or perceptual color correction.",
        "Only non-interlaced 8-bit RGB and RGBA PNG screenshots are accepted.",
        "PNG tRNS transparency is accepted only as a six-byte RGB color key; tRNS on RGBA or with another length is rejected."
      ].freeze
      PROVIDER = { "id" => "rea-cdp-browser", "name" => "REA Chrome DevTools Protocol observation provider", "version" => "2" }.freeze

      def initialize(args)
        @args = { "channel_threshold" => 0, "region_cell_pixels" => 16, "max_regions" => 32, "include_diff_image" => false }.merge(args)
        raise Error, "Only numeric comparison is available. Omit include_diff_image." unless @args["include_diff_image"] == false
        @threshold = Captures.integer(@args["channel_threshold"], 0..255)
        @cell = Captures.integer(@args["region_cell_pixels"], 4..256)
        @limit = Captures.integer(@args["max_regions"], 1..1024)
        @cells = {}
      end

      def compare
        require "chunky_png"
        @left, @right = %w[before after].map { |field| decode(@args[field]) }
        before, after = [@left, @right].map { |image| { "width" => image.width, "height" => image.height } }
        @width = before["width"]
        regions = @args.fetch("regions", [])
        validate_regions(regions, before, after)
        facts = { "before" => before, "after" => after, "channel_threshold" => @threshold, "limitations" => LIMITATIONS.dup }
        if before == after
          facts.merge!(measure(before.merge("x" => 0, "y" => 0), true))
          facts["region_diffs"] = regions.map { |region| measure(region).merge("region" => region) } if @args.key?("regions")
          add_regions(facts) unless @cells.empty?
        else
          facts.merge!("status" => "dimension_mismatch", "compared_pixels" => 0, "changed_pixels" => nil,
            "changed_ratio" => nil, "maximum_channel_delta" => nil, "mean_absolute_channel_delta" => nil, "changed_bounds" => nil)
          facts["region_diffs"] = nil if @args.key?("regions")
        end
        params = @args.except("before", "after").merge("before_artifact_sha256" => @args.dig("before", "sha256"),
          "after_artifact_sha256" => @args.dig("after", "sha256"), "comparison_input_sha256" => Evidence.digest(@args))
        Evidence.create(Unknowns::SUBJECT, "compare_web_screenshots", facts, parameters: params,
          provider: PROVIDER, predicate_type: "rea.web-screenshot-diff", authority: "analyst-inference", limitations: facts["limitations"])
      end

      private

      # Bound the expanded data before decoding pixels. Ignore ancillary chunks,
      # including textual metadata and embedded color profiles.
      def decode(artifact)
        encoded = artifact["data_base64"] if artifact.is_a?(Hash)
        unless encoded.is_a?(String) && encoded.bytesize <= 24 << 20 && artifact["media_type"] == "image/png"
          raise Error, "Expected a PNG screenshot artifact of at most 18 MiB."
        end
        bytes = Base64.strict_decode64(encoded)
        unless bytes.bytesize == artifact["bytes"] && Digest::SHA256.hexdigest(bytes) == artifact["sha256"]
          raise Error, "Screenshot artifact digest or size mismatch."
        end
        io = StringIO.new(bytes)
        raise Error, "Invalid PNG signature." unless io.read(8) == "\x89PNG\r\n\x1a\n".b
        data, width, height, mode, key = +"".b
        16_384.times do
          size, type = io.read(8)&.unpack("Na4")
          raise Error, "Invalid PNG chunk." unless type && size <= bytes.size
          chunk = io.read(size)
          raise Error, "Invalid PNG checksum." unless chunk&.size == size && io.read(4) == [Zlib.crc32(chunk, Zlib.crc32(type))].pack("N")
          case type
          when "IHDR"
            raise Error, "Invalid PNG header." if width || size != 13 || io.pos != 33
            width, height, depth, mode, compression, filter, interlace = chunk.unpack("NNCCCCC")
            unless (width * height).between?(1, 4_194_304) && [2, 6].include?(mode) && [depth, compression, filter, interlace] == [8, 0, 0, 0]
              raise Error, "Use a non-interlaced RGB or RGBA PNG up to 4 megapixels."
            end
          when "tRNS"
            raise Error, "Invalid transparency key." unless !key && mode == 2 && size == 6 && chunk.unpack("n3").max < 256
            key = ChunkyPNG::Color.rgb(*chunk.unpack("n3"))
          when "IDAT" then data << chunk
          when "IEND" then break
          else raise Error, "Unsupported PNG chunk." if type != "PLTE" && type.getbyte(0) < 97
          end
        end
        raise Error, "Missing PNG end marker." unless width && io.eof? && bytes.end_with?("\0\0\0\0IEND\xaeB\x60\x82".b)
        expected = height * (1 + width * (mode == 2 ? 3 : 4))
        pixels = +"".b
        decoder = Zlib::Inflate.new
        decoder.inflate(data) do |part|
          raise Error, "PNG exceeds its declared dimensions." if pixels.size + part.size > expected
          pixels << part
        end
        raise Error, "Invalid PNG pixel count." unless decoder.finished? && decoder.total_in == data.size && pixels.size == expected
        ChunkyPNG::Canvas.decode_png_pixelstream(pixels, width, height, mode, 8, 0, nil, key)
      rescue ArgumentError, Zlib::Error, ChunkyPNG::Exception
        raise Error, "Invalid PNG data."
      ensure
        decoder&.close
      end

      def validate_regions(regions, before, after)
        raise Error, "Select up to 1024 rectangles." unless regions.is_a?(Array) && regions.size <= 1024
        visits = regions.sum do |region|
          raise Error, "Invalid rectangle." unless region.is_a?(Hash) && region.keys.sort == %w[height width x y]
          x, y, width, height = region.values_at("x", "y", "width", "height")
          unless region.values.all?(Integer) && x >= 0 && y >= 0 && width > 0 && height > 0 &&
              [before, after].all? { |img| x + width <= img["width"] && y + height <= img["height"] }
            raise Error, "Selected regions must fit both PNG screenshots."
          end
          width * height
        end
        budget = Captures.integer(@args.fetch("max_region_pixel_visits", 2**26), 1...2**53)
        raise Error, "Selected regions exceed the pixel-comparison budget." if visits > [budget, 2**24].min
      end

      def measure(region, record_cells = false)
        x0, y0, width, height = region.values_at("x", "y", "width", "height")
        area = width * height
        left, right = @left.pixels, @right.pixels
        count = peak = total = 0
        bounds = []
        y0.upto(y0 + height - 1) do |y|
          index = y * @width
          x0.upto(x0 + width - 1) do |x|
            a, b = left[index + x], right[index + x]
            next if a == b
            red = ((a >> 24) - (b >> 24)).abs
            green = (((a >> 16) & 255) - ((b >> 16) & 255)).abs
            blue = (((a >> 8) & 255) - ((b >> 8) & 255)).abs
            alpha = ((a & 255) - (b & 255)).abs
            total += red + green + blue + alpha
            delta = [red, green, blue, alpha].max
            peak = delta if delta > peak
            next if delta <= @threshold
            count += 1
            extend_bounds(bounds, x, y)
            if record_cells
              cell = @cells[[x / @cell, y / @cell]] ||= [nil, nil, nil, nil, 0]
              extend_bounds(cell, x, y)
              cell[4] += 1
            end
          end
        end
        { "status" => count.zero? ? "identical" : "different", "compared_pixels" => area, "changed_pixels" => count,
          "changed_ratio" => count.fdiv(area), "maximum_channel_delta" => peak, "mean_absolute_channel_delta" => total.fdiv(area * 4),
          "changed_bounds" => bounds.empty? ? nil : rectangle(*bounds) }
      end

      def extend_bounds(box, x, y)
        box[0] = x if !box[0] || x < box[0]
        box[1] = y if !box[1] || y < box[1]
        box[2] = x if !box[2] || x > box[2]
        box[3] = y if !box[3] || y > box[3]
      end

      def rectangle(x, y, right, bottom)
        { "x" => x, "y" => y, "width" => right - x + 1, "height" => bottom - y + 1 }
      end

      def add_regions(facts)
        regions = []
        @cells.keys.each do |start|
          next unless @cells.key?(start)
          count, bounds, queue = 0, [], [start]
          queue.each do |x, y|
            x.pred.upto(x.succ) do |column|
              y.pred.upto(y.succ) do |row|
                box = @cells.delete([column, row])
                next unless box
                queue << [column, row] unless [column, row] == start
                extend_bounds(bounds, box[0], box[1])
                extend_bounds(bounds, box[2], box[3])
                count += box[4]
              end
            end
          end
          regions << rectangle(*bounds).merge("changed_pixels" => count)
        end
        regions.sort_by! { |r| [-r["width"] * r["height"], r["y"], r["x"]] }
        omitted = [regions.size - @limit, 0].max
        facts["changed_regions"] = { "cell_pixels" => @cell, "total" => regions.size, "omitted" => omitted, "items" => regions.first(@limit) }
        facts["limitations"] << "Returned the #{@limit} largest of #{regions.size} changed regions; raise max_regions or region_cell_pixels to see the rest." if omitted > 0
      end
    end
  end
end
