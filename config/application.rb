require_relative "boot"
require "rails"
require "action_controller/railtie"
require "action_view/railtie"
require "rails/test_unit/railtie"
require_relative "../lib/rea"

module Railit
  class Application < Rails::Application
    config.load_defaults 8.1
    config.eager_load = Rails.env.production?
    config.consider_all_requests_local = Rails.env.development?
    config.hosts = %w[localhost 127.0.0.1 ::1]
    config.cache_store = :memory_store, { size: 96 << 20, expires_in: 3600 }
    config.session_store :cookie_store, key: "_railit", same_site: :strict
    config.action_controller.allow_forgery_protection = !Rails.env.test?
    config.filter_parameters += [:file, :goal]
    config.public_file_server.enabled = true
    config.log_level = :warn
    config.content_security_policy do |policy|
      policy.default_src :self
      policy.object_src :none
      policy.base_uri :none
      policy.frame_ancestors :none
    end
  end
end
