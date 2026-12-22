# Rails serves SVGs as application/octet-stream, because one can carry scripts,
# and a browser won't show that as an image. The only ones here are application
# icons, cleaned on upload (SvgScrubber), so those are served as what they are.
# Everything else keeps Rails' own rules, which matter for HTML most of all.
Rails.application.config.after_initialize do
  ActiveStorage::Blob.class_eval do
    def content_type_for_serving
      svg = content_type == "image/svg+xml" || (filename.extension == "svg" && content_type == "application/octet-stream")
      svg ? "image/svg+xml" : super
    end
  end
end
