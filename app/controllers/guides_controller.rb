require "zip"

class GuidesController < ApplicationController
  def show
    @lessons = Guide.lessons
  end

  def sample
    filename = Guide::SAMPLES[params[:id]]
    return head :not_found unless filename
    bytes = case File.extname(filename)
    when ".elf"
      # A synthetic ELF64 header with no program or section data.
      ident = "\x7fELF\x02\x01\x01".b.ljust(16, "\0")
      ident + [1, 62, 1].pack("vvV").ljust(36, "\0") + [64, 56, 0, 64, 0, 0].pack("v*")
    when ".zip"
      directory = Rails.root.join("examples", File.basename(filename, ".zip"))
      Zip::OutputStream.write_buffer do |archive|
        directory.glob("**/*").select(&:file?).each do |file|
          archive.put_next_entry(file.relative_path_from(directory).to_s)
          archive.write(file.binread)
        end
      end.string
    else
      Rails.root.join("examples", filename).binread
    end
    send_data bytes, filename: filename, type: "application/octet-stream"
  end
end
