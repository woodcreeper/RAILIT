module Rea
  class Entropy
    LIMITATIONS = [
      "Entropy does not prove encryption; compressed and encrypted bytes cannot be distinguished by this measure.",
      "Entropy is rounded to four decimal places; thresholds classify those reported values. Small blocks can underestimate entropy.",
      "The file-wide hash and entropy cover the entire file; blocks and runs cover only the selected window. Empty input has entropy 0 by convention."
    ].freeze
    THRESHOLDS = { "high" => 7.2, "low" => 1 }.freeze
    PROVIDER = { "id" => "byte-entropy", "name" => "REA byte entropy", "version" => "1" }.freeze

    def self.inspect_file(path, block_size: 4096, offset: 0, length: nil)
      absolute = Rea.path(path)
      state = snapshot(File.stat(absolute))
      File.open(absolute, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
        raise Error, "File changed before reading." unless snapshot(io.stat) == state
        result = new.scan(io.binmode, absolute, block_size, offset, length)
        raise Error, "File changed while reading." unless snapshot(io.stat) == state && snapshot(File.stat(absolute)) == state
        subject = Evidence.subject(absolute, result.dig("artifact", "sha256"), "file")
        options = { "path" => absolute, "block_size" => block_size, "offset" => offset, "length" => length }.compact
        Evidence.create(subject, "inspect_byte_entropy", result, parameters: options, provider: PROVIDER,
          confidence: "observed", limitations: result["limitations"], caller_input_path: path,
          locations: [{ "kind" => "artifact-path", "path" => absolute }])
      end
    end

    def self.snapshot(stat)
      raise Error, "Expected a regular file." unless stat.file?
      [stat.dev, stat.ino, stat.size, stat.mode, stat.mtime, stat.ctime]
    end

    def scan(io, path, block_size, offset, length)
      unless block_size.is_a?(Integer) && block_size.between?(256, 65536) && (block_size & (block_size - 1)).zero?
        raise Error, "Use a power of two from 256 to 65536."
      end
      size = io.size
      raise Error, "Offset outside file." unless offset.is_a?(Integer) && offset.between?(0, size)
      length = size - offset if length.nil?
      raise Error, "Window outside file." unless length.is_a?(Integer) && length.between?(0, size - offset)
      raise Error, "Increase block_size or shorten length to fit 32768 blocks." if length > 32768 * block_size

      @counts = Hash.new(0)
      @sha = Digest::SHA256.new
      blocks, runs = [], []
      consume(io, offset)
      finish = offset + length
      while io.pos < finish
        start = io.pos
        bytes = read(io, [block_size, finish - start].min)
        counts = bytes.each_byte.tally
        counts.each { |byte, n| @counts[byte] += n }
        value = Entropy.compute(counts, bytes.bytesize)
        blocks << { "offset" => start, "length" => bytes.bytesize, "entropy" => value }
        level = value >= THRESHOLDS["high"] ? "high" : ("low" if value <= THRESHOLDS["low"])
        next unless level
        previous = runs.last
        if previous && previous["classification"] == level && previous["offset"] + previous["length"] == start
          previous["length"] += bytes.bytesize
        else
          runs << { "offset" => start, "length" => bytes.bytesize, "classification" => level }
        end
      end
      consume(io, size - finish)
      limitations = LIMITATIONS.dup
      if size.zero?
        limitations << "The file reports a size of 0, so no bytes were read. Generated files such as Linux /proc entries can report 0 while holding content; this result does not show that the file is empty."
      end
      {
        "artifact" => { "path" => path, "bytes" => size, "sha256" => @sha.hexdigest },
        "block_size" => block_size, "window" => { "offset" => offset, "length" => length },
        "file_entropy" => Entropy.compute(@counts, size), "thresholds" => THRESHOLDS,
        "blocks" => blocks, "runs" => runs, "limitations" => limitations
      }
    end

    private

    def read(io, count)
      data = io.read(count)
      raise Error, "File changed while reading." unless data&.bytesize == count
      @sha.update(data)
      data
    end

    def consume(io, count)
      while count.positive?
        bytes = read(io, [count, 65536].min)
        bytes.each_byte.tally(@counts)
        count -= bytes.bytesize
      end
    end

    def self.compute(counts, size)
      value = 0.0
      counts.each_value do |n|
        p = n.fdiv(size)
        value -= p * Math.log2(p)
      end
      rounded = (value * 10_000).round.fdiv(10_000)
      rounded == rounded.to_i ? rounded.to_i : rounded
    end
  end
end
