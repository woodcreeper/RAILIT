class Guide
  SAMPLES = {
    "notes-electron" => "notes-electron.zip",
    "notes-web" => "notes-web.zip",
    "upload" => "sightings.csv",
    "notes" => "orbit-notes.zip",
    "headers" => "x86_64-header.elf"
  }.freeze

  def self.lessons
    @lessons ||= YAML.safe_load_file(Rails.root.join("config/lessons.yml")).index_by { |item| item.fetch("id") }
  end
end
