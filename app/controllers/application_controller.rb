class ApplicationController < ActionController::Base
  layout "application"
  before_action :local_only

  helper_method :static_url

  private

  def static_url(name)
    "/#{name}?v=#{Rails.public_path.join(name).mtime.to_i}"
  end

  def local_only
    head :forbidden unless request.local?
  end

  def cache_key(id)
    "reports/#{session.id}/#{id}"
  end

  def retain(record)
    session[:active] = true
    id = SecureRandom.hex(12)
    Rails.cache.write(cache_key(id), record)
    id
  end

  def fetch_record(id)
    return Report.sample if id == Report::SAMPLE
    Rails.cache.read(cache_key(id)) || raise(Rea::Error, "Report expired. Open the file again.")
  end
end
