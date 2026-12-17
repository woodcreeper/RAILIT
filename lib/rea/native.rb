module Rea
  module Native
    extend self

    MACH = { 7 => "x86", 0x1000007 => "x86_64", 12 => "arm", 0x100000c => "arm64", 18 => "powerpc" }.freeze
    ELF = { 3 => "x86", 62 => "x86_64", 40 => "arm", 183 => "arm64", 8 => "mips", 243 => "riscv", 20 => "powerpc" }.freeze
    PE = { 332 => "x86", 34404 => "x86_64", 452 => "arm", 43620 => "arm64" }.freeze

    def header(data, file_size: data.size)
      magic = data.unpack1("N")
      case magic
      when 0x7f454c46
        bits = { 1 => 32, 2 => 64 }[data.getbyte(4)]
        order = { 1 => "v", 2 => "n" }[data.getbyte(5)]
        return unless bits && order && data.size >= (bits == 32 ? 52 : 64)
        type, cpu = data.unpack("@16#{order}2")
        { "format" => "elf", "architecture" => ELF[cpu], "bits" => bits,
          "byte_order" => order == "v" ? "little" : "big", "file_type" => type, "machine" => cpu }
      when 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe
        return if data.size < 28
        little = [0xcefaedfe, 0xcffaedfe].include?(magic)
        cpu, subtype, type, commands = data.unpack(little ? "@4V4" : "@4N4")
        { "format" => "mach-o", "architecture" => MACH[cpu], "machine" => cpu, "subtype" => subtype,
          "file_type" => type, "load_commands" => commands, "byte_order" => little ? "little" : "big",
          "bits" => [0xfeedfacf, 0xcffaedfe].include?(magic) ? 64 : 32 }
      when 0xcafebabe, 0xcafebabf
        count = data.unpack1("@4N")
        stride = magic == 0xcafebabe ? 20 : 32
        return unless count && count.between?(1, 128) && 8 + count * stride <= data.size
        slices = count.times.map do |i|
          cpu, subtype, offset, size = data.unpack("@#{8 + i * stride}" + (stride == 20 ? "N4" : "N2Q>2"))
          return if offset + size > file_size || offset < 8 + count * stride
          { "architecture" => MACH[cpu], "subtype" => subtype, "offset" => offset, "length" => size }
        end
        { "format" => "mach-o-universal", "slices" => slices }
      else
        return unless data.start_with?("MZ") && data.size >= 64
        offset = data.unpack1("@60V")
        return unless offset + 24 <= data.size && data.byteslice(offset, 4) == "PE\0\0"
        cpu, sections = data.unpack("@#{offset + 4}v2")
        { "format" => "pe", "architecture" => PE[cpu], "machine" => cpu, "sections" => sections }
      end
    end
  end
end
