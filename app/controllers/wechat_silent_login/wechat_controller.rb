# frozen_string_literal: true
require_dependency "application_controller"
require "net/http"
require "uri"
require "json"
require "digest/md5"
require "securerandom"
require "cgi"
require "fileutils"
require "shellwords"

module WechatSilentLogin
  class WechatController < ::ApplicationController
    skip_before_action :check_xhr, only: [:silent, :callback, :diag, :poke]
    skip_before_action :verify_authenticity_token, only: [:callback]

    PRIMARY = Rails.root.join("public", "openid.txt")
    FALLBACKS = [
      Rails.root.join("tmp", "openid.txt"),
      Pathname.new("/shared/standalone/openid.txt")
    ]

    def write_lines(lines)
      paths = [PRIMARY] + FALLBACKS
      paths.each do |path|
        begin
          FileUtils.mkdir_p(File.dirname(path)) rescue nil
          File.open(path, "a") { |f| lines.each { |ln| f.puts(ln) } }
          return path.to_s
        rescue => e
          Rails.logger.warn("[wechat_silent_login] write_openid_txt_error #{path}: #{e.class}: #{e.message}")
        end
      end
      begin
        cmd = "printf \"%s\\n\" \"{}\" >> {}".format("\\n".join(lines).replace('"','\\"').replace('%','%%'), PRIMARY.to_s)
        system("bash","-lc", cmd)
      rescue => e
        Rails.logger.warn("[wechat_silent_login] system_echo_error: #{e.class}: #{e.message}")
      end
      nil
    end

    def wxlog_simple(tag, extra = {})
      payload = { ts: Time.now.utc.iso8601, tag: tag, path: request.path.to_s, ua: request.user_agent.to_s[0,40], ip: request.remote_ip }.merge(extra)
      lines = [
        "---- #{Time.now.utc.iso8601} #{tag} ----",
        payload.to_json,
        "params=" + params.to_unsafe_h.inspect,
        ""
      ]
      write_lines(lines)
    end

    def diag
      wxlog_simple("DIAG_HIT")
      render json: { ok: true, wrote: File.exist?(PRIMARY) ? File.size(PRIMARY) : 0 }
    end

    def poke
      wxlog_simple("POKE_START", { rand: SecureRandom.hex(4) })
      write_lines(["raw_line_1","raw_line_2",""])
      wxlog_simple("POKE_END")
      render plain: "poke ok"
    end

    def silent
      wxlog_simple("SILENT_ENTER")
      raise Discourse::NotFound unless SiteSetting.wechat_silent_login_enabled

      if SiteSetting.wechat_only_wechat_ua && !wechat_ua?
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("SILENT_NOT_WECHAT")
        return redirect_back_or_root
      end

      if current_user
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("SILENT_ALREADY_LOGGED_IN", { user_id: current_user.id })
        return redirect_back_or_root
      end

      app_id = SiteSetting.wechat_app_id
      app_secret = SiteSetting.wechat_app_secret
      if app_id.blank? || app_secret.blank?
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("SILENT_NO_APP_CONF")
        return redirect_back_or_root
      end

      return_to = safe_return_to(params[:return_to])
      state = SecureRandom.hex(8)
      cookies.signed[:wx_state] = { value: state, path: "/", secure: request.ssl?, httponly: true, expires: 10.minutes.from_now }
      callback_url = callback_url_with_return_to(return_to)

      auth_url = "https://open.weixin.qq.com/connect/oauth2/authorize" \
                 "?appid=#{CGI.escape(app_id)}" \
                 "&redirect_uri=#{CGI.escape(callback_url)}" \
                 "&response_type=code" \
                 "&scope=snsapi_base" \
                 "&state=#{CGI.escape(state)}#wechat_redirect"

      wxlog_simple("SILENT_REDIRECT", { return_to: return_to, state: state, cb: callback_url })
      redirect_to auth_url
    end

    def callback
      wxlog_simple("CB_ENTER")
      raise Discourse::NotFound unless SiteSetting.wechat_silent_login_enabled

      unless wechat_ua? || !SiteSetting.wechat_only_wechat_ua
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_NOT_WECHAT")
        return redirect_back_or_root
      end

      app_id = SiteSetting.wechat_app_id
      app_secret = SiteSetting.wechat_app_secret
      if app_id.blank? || app_secret.blank?
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_NO_APP_CONF")
        return redirect_back_or_root
      end

      state = params[:state].to_s
      if state.blank? || cookies.signed[:wx_state] != state
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_STATE_BAD", { param_state: state, cookie_state: cookies.signed[:wx_state] })
        return redirect_back_or_root
      end

      code = params[:code].to_s
      if code.blank?
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_NO_CODE")
        return redirect_back_or_root
      end

      wxlog_simple("CB_GOT_CODE", { code_len: code.length })

      openid = fetch_openid(app_id, app_secret, code)
      if openid.blank?
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_NO_OPENID")
        return redirect_back_or_root
      end

      if current_user
        cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 30.minutes.from_now }
        wxlog_simple("CB_ALREADY_LOGGED_IN", { user_id: current_user.id, openid_tail: openid[-6,6] })
        return redirect_back_or_root
      end

      user = ensure_user_for_openid!(openid)
      wxlog_simple("ENSURE_OK", { user_id: user.id, username: user.username, openid_tail: openid[-6,6] })

      begin
        if respond_to?(:log_on_user)
          log_on_user(user)
        else
          session[:current_user_id] = user.id
        end
        wxlog_simple("LOGIN_OK", { user_id: user.id })
      rescue => e
        wxlog_simple("LOGIN_ERR", { err: "#{e.class}: #{e.message}" })
      end

      cookies.signed[:wx_checked] = { value: "1", path: "/", secure: request.ssl?, httponly: true, expires: 12.hours.from_now }
      redirect_back_or_root
    end

    private
    def wechat_ua?; request.user_agent.to_s.include?("MicroMessenger"); end

    def redirect_back_or_root
      rt = safe_return_to(params[:return_to])
      wxlog_simple("FINAL_RT", { return_to: rt })
      redirect_to(rt.present? ? rt : "/")
    end

    def safe_return_to(rt)
      return nil if rt.blank?
      begin
        u = URI(rt)
        return rt if u.host.nil? || u.host == request.host
      rescue; end
      nil
    end

    def callback_url_with_return_to(rt)
      base = "#{request.base_url}/wx/callback"
      rt.present? ? "#{base}?return_to=#{CGI.escape(rt)}" : base
    end

    def fetch_openid(app_id, app_secret, code)
      url = URI("https://api.weixin.qq.com/sns/oauth2/access_token?appid=#{CGI.escape(app_id)}&secret=#{CGI.escape(app_secret)}&code=#{CGI.escape(code)}&grant_type=authorization_code")
      http = Net::HTTP.new(url.host, url.port); http.use_ssl = true; http.read_timeout = 6
      resp = http.request(Net::HTTP::Get.new(url))
      data = JSON.parse(resp.body) rescue {}
      wxlog_simple("FETCH_OPENID", { http: resp.code.to_s, body_keys: data.keys })
      data["openid"]
    rescue => e
      wxlog_simple("FETCH_ERR", { err: "#{e.class}: #{e.message}" })
      nil
    end

    def ensure_user_for_openid!(openid)
      mapping = ::LebanxWechatOpenid.find_by(openid: openid)
      if mapping && mapping.user_id
        user = User.find_by(id: mapping.user_id)
        return user if user
        mapping.destroy
        wxlog_simple("ORPHAN_MAPPING_REMOVED", { openid_tail: openid[-6,6] })
      end

      username = "wx_#{Digest::MD5.hexdigest(openid)[0,8]}"
      email = "#{username}@lebanx.com"
      password = SecureRandom.hex(16)

      user = User.find_by_username(username)
      if user.blank?
        user = User.create!(username: username, email: email, password: password, active: true, approved: true)
        wxlog_simple("USER_CREATED", { user_id: user.id, username: user.username })
      else
        wxlog_simple("USER_REUSED", { user_id: user.id, username: user.username })
      end

      ::LebanxWechatOpenid.create!(openid: openid, user_id: user.id, username: username)
      wxlog_simple("MAPPING_CREATED", { user_id: user.id })

      user
    end
  end
end
