require "test_helper"

class UploadsAndLinksTest < ActionDispatch::IntegrationTest
  test "nobody can upload a file without going through a form that takes one" do
    assert_no_difference -> { ActiveStorage::Blob.count } do
      post "/rails/active_storage/direct_uploads", params: {blob: {filename: "a.html", byte_size: 1, checksum: "x", content_type: "text/html"}}, as: :json
    end

    assert_response :not_found
  end

  test "an uploaded page is served as a file, and an SVG icon as an image" do
    page = ActiveStorage::Blob.create_and_upload!(io: StringIO.new("<script>1</script>"), filename: "a.html", content_type: "text/html", identify: false)
    icon = ActiveStorage::Blob.create_and_upload!(io: StringIO.new("<svg xmlns='http://www.w3.org/2000/svg'/>"), filename: "a.svg", content_type: "image/svg+xml", identify: false)
    untyped = ActiveStorage::Blob.create_and_upload!(io: StringIO.new("<svg xmlns='http://www.w3.org/2000/svg'/>"), filename: "a.svg", content_type: "application/octet-stream", identify: false)

    assert_equal "application/octet-stream", page.content_type_for_serving
    assert_equal "image/svg+xml", icon.content_type_for_serving
    assert_equal "image/svg+xml", untyped.content_type_for_serving
  end

  test "an application's links have to be web addresses" do
    app = applications(:kavita_app)

    ["javascript:alert(1)//http://x.example.com", "data:text/html,http://x.example.com", "http://", "not a url"].each do |url|
      app.landing_url = url
      assert_not app.valid?, url
      assert app.errors[:landing_url].any?, url
    end

    ["https://kavita.example.com/", "http://nas.local:8080/kavita", nil, ""].each do |url|
      app.landing_url = url
      assert app.valid?, "#{url.inspect}: #{app.errors.full_messages}"
    end
  end

  test "a link can't choose where the sign-in page is" do
    %w[grafana evil].each { |name| Application.create!(name: name, slug: "links-#{name}", app_type: "forward_auth", domain_pattern: "#{name}.example.com") }

    get "/api/verify", params: {rd: "https://evil.example.com/x"},
      headers: {"Accept" => "text/html", "X-Forwarded-Host" => "grafana.example.com", "X-Forwarded-Uri" => "/?rd=https://evil.example.com/x"}

    assert_response :redirect
    location = URI(response.location)
    assert_equal "/signin", location.path
    assert_not_equal "evil.example.com", location.host
  end
end
