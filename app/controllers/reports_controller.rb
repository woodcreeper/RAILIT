class ReportsController < ActionController::Base
  layout "application"
  before_action :local_only
  rescue_from Rea::Error, with: :invalid_input

  def show
    @id = params[:id] || Report::SAMPLE
    record = fetch_record(@id)
    if request.format.json?
      send_data JSON.generate(record), filename: "#{record["evidence_id"]}.json", type: "application/json"
      return
    end
    @report = Report.new(record)
    @tab = @report.tables.key?(params[:tab]) ? params[:tab] : @report.tables.keys.first
    @query = params[:q].to_s.strip
    if @tab
      @table = @report.tables.fetch(@tab)
      matches = @table[:rows]
      if @query.present?
        needle = @query.downcase
        matches = matches.select { |row| row.to_s.downcase.include?(needle) }
      end
      @total = matches.size
      @pages = [1, (@total / 50.0).ceil].max
      @page = params[:page].to_s.to_i.clamp(1, @pages)
      @rows = matches.slice((@page - 1) * 50, 50)
    end
  end

  def create
    store(upload)
  end

  def compare
    left = fetch_record(params[:id])
    right = upload
    store(Rea::Views.compare(left, right))
  end

  def destroy
    Rails.cache.delete(cache_key(params[:id]))
    redirect_to root_path, status: :see_other
  end

  private

  def local_only
    head :forbidden unless request.local?
  end

  def upload
    file = params[:file]
    raise Rea::Error, "Select a file to analyze." unless file.is_a?(ActionDispatch::Http::UploadedFile)
    name = File.basename(file.original_filename)
    Rea::Analysis.new.call(file.path, display_path: name)
  end

  def cache_key(id)
    "reports/#{session.id}/#{id}"
  end

  def fetch_record(id)
    return Report.sample if id == Report::SAMPLE
    Rails.cache.read(cache_key(id)) || raise(Rea::Error, "Report expired. Open the file again.")
  end

  def store(record)
    session[:active] = true
    id = SecureRandom.hex(12)
    Rails.cache.write(cache_key(id), record)
    redirect_to report_path(id), status: :see_other
  end

  def invalid_input(error)
    redirect_to root_path, alert: error.message.truncate(240), status: :see_other
  end
end
