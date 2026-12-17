require "zip"

class Rebuild
  def self.examples
    Guide.lessons.slice("notes", "timer", "records").transform_values { |item| item.values_at("title", "prompt") }
  end

  LABS = %w[dino notion aegis dx-ball ctf th04].freeze
  CSV_LESSONS = %w[notes-web notes-electron].freeze
  attr_reader :goal, :source, :plan

  def initialize(goal:, file: nil, lesson: nil, &evidence)
    @goal = goal.strip
    if lesson.present?
      item = Guide.lessons.fetch(lesson) { raise Rea::Error, "Choose an example from the guide." }
      @source = Source.new(nil)
      @goal = item.fetch("intro")
      @plan = lesson_plan(lesson, item.fetch("title"))
    else
      raise Rea::Error, "Add a file or describe the app you want." if @goal.empty? && !file
      raise Rea::Error, "Keep the request under 2,000 characters." if @goal.size > 2000
      @source = Source.new(file, &evidence)
      @plan = Planner.new(@goal, source).call
    end
    @plan["storage_id"] = SecureRandom.hex(12) if @plan
  end

  def title = plan.fetch("title")
  def slug = title.parameterize.presence || "rebuild"

  def features
    case plan.fetch("kind")
    when "records" then ["Add, edit and delete entries", "Search all fields", "Export CSV and JSON"]
    when "tasks" then ["Add and remove tasks", "Mark complete", "Filter by status"]
    when "notes" then ["Autosave in this browser", "Word and character counts", "Copy to clipboard"]
    when "timer" then ["Countdown from #{plan["seconds"]} seconds", "Start, pause and reset"]
    when "lab" then Guide.lessons.fetch(plan["lesson"]).fetch("steps")
    when "counter" then ["Starts at #{plan["start"]}", "Adjust by #{plan["step"]}", "Reset"]
    end
  end

  def page
    config = ERB::Util.json_escape(JSON.generate(plan))
    html = File.read(Rails.root.join("lib/starter/index.html"))
    behavior = File.read(Rails.root.join("lib/starter/#{plan.fetch("kind")}.js"))
    html.sub("/* BEHAVIOR */") { behavior }.sub("/* PLAN */") { config }
  end

  def archive
    files = {
      "Gemfile" => "source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 8.1.0\"\ngem \"puma\", \"~> 7.0\"\n",
      "config.ru" => "require_relative \"app\"\nrun Starter::Application\n",
      "app.rb" => File.read(Rails.root.join("lib/starter/app.rb")),
      "index.html" => page,
      "README.md" => "# RAILIT starter\n\nOpen index.html directly, or run `bundle install` and `bundle exec puma -b tcp://127.0.0.1:3001` with Ruby 3.4.\n\nData stays in the browser.\n",
      "spec.json" => JSON.pretty_generate({ request: goal, plan: plan, features: features, observations: source.signals,
                                            input_sha256: source.sha256 })
    }
    Zip::OutputStream.write_buffer do |zip|
      files.each { |path, body| zip.put_next_entry(path); zip.write(body) }
    end.string
  end

  private

  def lesson_plan(lesson, title)
    config = { "lesson" => lesson, "title" => title }
    case lesson
    when *LABS then config.merge("kind" => "lab")
    when *CSV_LESSONS then config.merge("kind" => "records", "fields" => %w[id title])
    else raise Rea::Error, "Choose an interactive example."
    end
  end
end
