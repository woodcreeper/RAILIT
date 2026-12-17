ENV["RAILS_ENV"] = "test"
require_relative "../config/environment"
require "rails/test_help"
require "tmpdir"
require "open3"
require "zip"

class ActiveSupport::TestCase
  setup { @dir = Dir.mktmpdir }
  teardown { FileUtils.remove_entry(@dir) }

  def write(name, data)
    path = File.join(@dir, name)
    FileUtils.mkdir_p(File.dirname(path))
    File.binwrite(path, data)
    path
  end

  def zip(entries)
    Zip::OutputStream.write_buffer do |stream|
      entries.each { |name, data| stream.put_next_entry(name); stream.write(data) }
    end.string
  end

  def inspect_path(path, **options)
    Rea::Analysis.new.call(path, **options)
  end
end
