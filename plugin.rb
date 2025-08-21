# frozen_string_literal: true
# name: discourse-wechat-silent-login-20250821-logs-simple
# about: WeChat silent login with very simple multi-way logging to public/openid.txt
# version: 1.0.3
# authors: GleeBuild + ChatGPT
# required_version: 3.0.0

enabled_site_setting :wechat_silent_login_enabled

after_initialize do
  module ::WechatSilentLogin
    PLUGIN_NAME ||= "discourse-wechat-silent-login-20250821-logs-simple"
  end

  require_relative "lib/wechat_silent_login/engine"

  # Minimal before_action to trigger only on GET/HTML and not logged-in
  add_to_class(:application_controller, :maybe_trigger_wechat_silent_login) do
    def maybe_trigger_wechat_silent_login
      return unless SiteSetting.wechat_silent_login_enabled

      only_wechat = SiteSetting.try(:wechat_only_wechat_ua) != false
      ua = request.user_agent.to_s
      is_wechat = ua.include?("MicroMessenger")
      return if only_wechat && !is_wechat

      return if current_user.present?
      return unless request.get?
      return if request.xhr?

      p = request.path.to_s
      return if p.start_with?("/admin") || p.start_with?("/rails") || p.start_with?("/wx/")
      return if cookies.signed[:wx_checked] == "1"
      return if SiteSetting.wechat_app_id.blank? || SiteSetting.wechat_app_secret.blank?

      redirect_to ::WechatSilentLogin::Engine.routes.url_helpers.silent_wechat_path(return_to: request.original_url)
    end
  end

  ApplicationController.prepend_before_action :maybe_trigger_wechat_silent_login
end
