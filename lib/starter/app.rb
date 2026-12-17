require "bundler/setup"
require "rails"
require "action_controller/railtie"

module Starter
  class Application < Rails::Application
    config.root = __dir__
    config.load_defaults 8.1
    config.eager_load = false
    config.hosts = %w[localhost 127.0.0.1]
    routes.append { root "home#show" }
  end
end

class HomeController < ActionController::Base
  def show
    send_file Rails.root.join("index.html"), disposition: "inline", type: "text/html"
  end
end

Starter::Application.initialize!
