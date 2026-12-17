require "test_helper"
require "oxc"

class RebuildsTest < ActionDispatch::IntegrationTest
  setup { host! "localhost" }

  def upload(path)
    Rack::Test::UploadedFile.new(path, "application/octet-stream", true)
  end

  test "home, examples, guide and current section share one catalog" do
    get root_path
    assert_response :success
    assert_select "h1", /DREAM IT\? RAILIT\./
    assert_select ".mast p", "Flip It and Reverse It."
    assert_select ".example", count: Rebuild.examples.size
    assert_select "nav [aria-current=page]", "Builder"
    get guide_path
    assert_response :success
    assert_select "nav [aria-current=page]", "How to"
    assert_select "details", count: Guide.lessons.size
    Guide.lessons.each do |id, lesson|
      assert_select "details##{id} summary strong", lesson["title"]
      assert_equal 3, lesson["steps"].length
      if lesson["prompt"]
        plan = Rebuild.new(goal: lesson["prompt"]).plan
        assert_equal id, plan["kind"]
      end
    end
  end

  test "preview is a sandbox and the same app ships with a spec and Rails source" do
    post rebuilds_path, params: { goal: Rebuild.examples["records"].last }
    assert_response :see_other
    follow_redirect!
    assert_response :success
    assert_select "h1", "Field notes"
    assert_select "iframe[sandbox='allow-scripts allow-downloads']"
    path = request.path
    get "#{path}/preview"
    assert_response :success
    assert_includes response.headers["Content-Security-Policy"], "sandbox allow-scripts"
    assert_not_includes response.headers["Content-Security-Policy"], "allow-same-origin"
    page = response.body
    assert_valid_script page
    get "#{path}/download"
    assert_equal page, response.body
    assert_includes response.headers["Content-Disposition"], "field-notes.html"
    get "#{path}/download.zip"
    assert_equal "application/zip", response.media_type
    Zip::File.open_buffer(response.body) do |zip|
      assert_equal page.b, zip.read("index.html").b
      assert_includes zip.read("app.rb"), "Rails::Application"
      assert_includes zip.read("config.ru"), "run Starter::Application"
      spec = JSON.parse(zip.read("spec.json"))
      assert_equal %w[Species Date Count Location], spec.dig("plan", "fields")
      assert_equal Rebuild.examples["records"].last, spec["request"]
    end
    stranger = open_session
    stranger.host! "localhost"
    stranger.get "#{path}/download"
    stranger.assert_redirected_to root_path
    delete path
    get path
    assert_redirected_to root_path
  end

  test "rejects unsupported goals and server paths, preserves evidence for an unrecognized upload" do
    [{}, { goal: "   " }, { goal: "x" * 2001 }, { goal: "teleport a banana" },
     { lesson: "../app" }, { file: "/etc/hosts" }].each do |params|
      post rebuilds_path, params: params
      assert_response :unprocessable_entity
    end
    post rebuilds_path, params: { file: upload(write("sample.bin", "\x00\x01".b)) }
    assert_response :unprocessable_entity
    link = css_select("a[href^='/reports/']").first
    assert link
    get link["href"]
    assert_select "h1", "sample.bin"
  end

  test "uploaded data is structural and safely embedded" do
    dangerous = "</script><script>alert(1)</script>"
    csv = "species,#{dangerous}\nPRIVATE,123\n"
    post rebuilds_path, params: { file: upload(write("birds.csv", csv)) }
    assert_response :see_other
    follow_redirect!
    assert_select ".spec a", /View inspection/
    get "#{request.path}/preview"
    refute_includes response.body, dangerous
    refute_includes response.body, "PRIVATE"
    assert_includes response.body, '\u003c/script\u003e'
    assert_valid_script response.body
  end

  test "HTML, archived HTML, object arrays, JavaScript and text briefs" do
    form = '<title>Guests</title><label for="n">Name</label><input id="n"><input placeholder="Seat">'
    cases = [
      ["inline.html", "<label>Species<input></label>", "records", "Collection", ["Species"]],
      ["form.html", form, "records", "Guests", %w[Name Seat]],
      ["example.zip", zip("src/index.html" => form), "records", "Guests", %w[Name Seat]],
      ["notes.html", "<textarea></textarea>", "notes", "Notes", nil],
      ["reading.json", '[{"Book":"Dune","Rating":5}]', "records", "Collection", %w[Book Rating]],
      ["words.js", "export function countWords(t) { return 0 }", "notes", "Words", nil],
      ["brief.md", 'Make a checklist called "Prep"', "tasks", "Prep", nil]
    ]
    cases.each do |name, data, kind, title, fields|
      file = ActionDispatch::Http::UploadedFile.new(tempfile: File.open(write(name, data)), filename: name)
      build = Rebuild.new(goal: "", file: file)
      assert_equal [kind, title, fields], build.plan.values_at("kind", "title", "fields"), name
      assert_valid_script build.page
      file.tempfile.close
    end
  end

  test "database fields without data" do
    require "sqlite3"
    path = File.join(@dir, "plants.db")
    SQLite3::Database.open(path) do |db|
      db.execute("CREATE TABLE plants (id INTEGER PRIMARY KEY, species TEXT, place TEXT)")
      db.execute("INSERT INTO plants (species, place) VALUES ('Oak', 'Private')")
    end
    post rebuilds_path, params: { file: upload(path) }
    follow_redirect!
    assert_select "h1", "Plants"
    get "#{request.path}/preview"
    assert_includes response.body, '"fields":["species","place"]'
    refute_includes response.body, "Private"
  end

  test "all interactive lessons can be built, previewed and downloaded" do
    (Rebuild::LABS + Rebuild::CSV_LESSONS).each do |id|
      post rebuilds_path, params: { lesson: id }
      follow_redirect!
      assert_select "h1", Guide.lessons.fetch(id).fetch("title")
      get "#{request.path}/download"
      assert_response :success
      assert_includes response.body, %("lesson":"#{id}")
      assert_valid_script response.body
    end
  end

  test "counter, timer and theme settings follow the brief" do
    counter = Rebuild.new(goal: Guide.lessons["counter"]["prompt"])
    assert_equal [10, 5, "purple"], counter.plan.values_at("start", "step", "color")
    timer = Rebuild.new(goal: "Dark 3-second countdown")
    assert_equal [3, true], timer.plan.values_at("seconds", "dark")
    assert_valid_script timer.page
    assert_valid_script counter.page
  end

  test "sample files support the complete guide round trip" do
    Guide::SAMPLES.each do |id, filename|
      get guide_sample_path(id)
      assert_response :success
      assert_includes response.headers["Content-Disposition"], filename
      file = upload(write(filename, response.body))
      if id == "headers"
        post reports_path, params: { file: file }
        follow_redirect!
        get request.path, params: { tab: "Headers" }
        assert_select "td", /x86_64/
        next
      end
      post rebuilds_path, params: { file: file }
      assert_response :see_other, id
      follow_redirect!
      path = request.path
      get "#{path}/download.zip"
      spec = nil
      Zip::File.open_buffer(response.body) { |zip| spec = JSON.parse(zip.read("spec.json")) }
      assert_equal Digest::SHA256.file(file.path).hexdigest, spec["input_sha256"]
      if id == "notes"
        assert_equal "notes", spec.dig("plan", "kind")
      else
        expected = id == "upload" ? %w[Species Date Count Location] : %w[id title]
        assert_equal expected, spec.dig("plan", "fields"), id
      end
    end
    get guide_sample_path("bogus")
    assert_response :not_found
  end

  test "forgetting a report unlinks the preview but keeps the editable starter" do
    post rebuilds_path, params: { file: upload(write("items.csv", "A,B\n" + "x,y\n" * 530_000)) }
    follow_redirect!
    path = request.path
    assert_select "h1", "Items"
    report_url = css_select(".spec a[href^='/reports/']").first["href"]
    delete report_url
    get path
    assert_response :success
    assert_select "a[href^='/reports/']", count: 0
    get "#{path}/download"
    assert_includes response.body, '"fields":["A","B"]'
  end

  test "different builds do not share a browser storage key" do
    a, b = Array.new(2) { Rebuild.new(goal: "Make a notepad") }
    refute_equal a.plan.fetch("storage_id"), b.plan.fetch("storage_id")
    assert_equal a.page, a.page
  end

  private

  def assert_valid_script(body)
    scripts = Nokogiri::HTML5.parse(body).css("script")
    assert_equal 1, scripts.size
    parsed = Oxc.parse(scripts.first.text, filename: "generated.js")
    refute parsed.errors?, parsed.errors.inspect
  end
end
