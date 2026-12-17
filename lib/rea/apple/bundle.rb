module Rea
  module Apple
    class Bundle
      attr_reader :root, :links

      def initialize(path, existing = nil)
        path = path.delete_suffix("/")
        raise Error, "Choose an unlinked .app directory." unless path.end_with?(".app") && !File.symlink?(path)
        @path = File.realpath(path)
        @links = 0
        contents = File.directory?(File.join(@path, "Contents"))
        info = file(contents ? "Contents/Info.plist" : "Info.plist")
        @root = { "caller_path" => path, "canonical_path" => @path, "info_plist_path" => info,
          "layout" => contents ? "contents" : "root", "executable_sha256" => nil }
        if existing
          raise Error, "Bundle root changed." unless existing.except("caller_path") == @root.except("caller_path")
          @root = existing
        end
      end

      def files
        return @files if @files
        require "find"
        files = []
        count = 0
        Find.find(@path, ignore_error: false) do |entry|
          count += 1
          raise Error, "Bundle exceeds 100,000 paths." if count > 100_000
          stat = File.lstat(entry)
          @links += 1 if stat.symlink?
          files << entry.delete_prefix(@path + "/") if stat.file?
        end
        @files = files.sort
      end

      def file(name)
        unless name.is_a?(String) && !name.empty? && !name.include?("\0") && !name.include?("\\")
          raise Error, "Choose a relative file in the bundle."
        end
        path = @path
        name.split("/", -1).each do |part|
          raise Error, "Invalid bundle path." if part.empty? || part == "." || part == ".."
          path = File.join(path, part)
          raise Error, "Linked bundle resources are unsupported." if File.symlink?(path)
        end
        raise Error, "Expected a regular bundle resource." unless File.file?(path)
        path
      end
    end
  end
end
