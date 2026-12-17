class RebuildsController < ApplicationController
  before_action :load_build, only: %i[show download preview]
  rescue_from Rea::Error, with: :invalid_input

  def new
    @goal = Rebuild.examples.dig(params[:example], 1)
    if params[:revise].present?
      previous, = Rails.cache.read(build_key(params[:revise]))
      @goal = previous&.goal
      @reattach = previous&.source&.sha256.present?
    end
  end

  def create
    file = params[:file]
    if file && !file.is_a?(ActionDispatch::Http::UploadedFile)
      raise Rea::Error, "Choose a local file."
    end
    @goal = params[:goal].to_s
    @build = Rebuild.new(goal: @goal, file: file, lesson: params[:lesson]) do |record|
      @report_id = retain(record)
    end
    unless @build.plan
      flash.now[:alert] = "I couldn’t identify a supported behavior. Describe a smaller feature or specify the fields for a tracker."
      return render :new, status: :unprocessable_entity
    end
    session[:active] = true
    id = SecureRandom.hex(12)
    Rails.cache.write(build_key(id), [@build, @report_id])
    redirect_to rebuild_path(id), status: :see_other
  end

  def show
    @report_id = nil if @report_id && !Rails.cache.exist?(cache_key(@report_id))
  end

  def preview
    response.set_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; sandbox allow-scripts allow-downloads")
    render html: @build.page.html_safe, layout: false
  end

  def download
    if params[:format] == "zip"
      send_data @build.archive, type: "application/zip", filename: "#{@build.slug}.zip"
    else
      send_data @build.page, type: "text/html", filename: "#{@build.slug}.html"
    end
  end

  def destroy
    key = build_key(params[:id])
    _, report = Rails.cache.read(key)
    Rails.cache.delete(cache_key(report)) if report
    Rails.cache.delete(key)
    redirect_to root_path, status: :see_other
  end

  private

  def build_key(id)
    "builds/#{session.id}/#{id}"
  end

  def load_build
    @build, @report_id = Rails.cache.read(build_key(params[:id]))
    redirect_to root_path, alert: "This preview expired. Start a new rebuild." unless @build
  end

  def invalid_input(error)
    flash.now[:alert] = error.message.truncate(240)
    render :new, status: :unprocessable_entity
  end
end
