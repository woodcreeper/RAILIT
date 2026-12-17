require_relative "test_helper"

class ReportsTest < ActionDispatch::IntegrationTest
  setup { host! "localhost" }

  test "sample, graph, filtering and JSON export use the same evidence" do
    get inspect_sample_path
    assert_response :success
    assert_select ".graph a", minimum: 1
    assert_select "tbody tr", count: Rea::Views.index(Report.sample).size
    get inspect_sample_path, params: { tab: "Modules", q: "countWords" }
    assert_select "tbody tr", count: 1
    get report_path("sample", format: :json)
    assert_equal Report.sample, Rea::Evidence.verify!(JSON.parse(response.body))
  end

  test "upload, session privacy, comparison and forget" do
    upload = ->(path) { Rack::Test::UploadedFile.new(path, "application/octet-stream", true) }
    post reports_path, params: { file: upload.call(write("a.bin", "before")) }
    assert_response :see_other
    follow_redirect!
    assert_response :success
    assert_select "h1", "a.bin"
    assert_select ".metrics div", /1File$/
    assert_select "td[data-label='SHA-256'] button[data-copy]", count: 1
    url = request.path
    other = open_session
    other.host! "localhost"
    other.get url
    other.assert_response :see_other
    post "#{url}/compare", params: { file: upload.call(write("b.bin", "after")) }
    follow_redirect!
    assert_select ".tag", "changed"
    delete url
    get url
    assert_redirected_to root_path
  end

  test "does not accept arbitrary local paths or nonlocal requests" do
    post reports_path, params: { file: "/etc/hosts" }
    assert_redirected_to root_path
    get root_path, env: { "REMOTE_ADDR" => "192.0.2.10" }
    assert_response :forbidden
  end
end
