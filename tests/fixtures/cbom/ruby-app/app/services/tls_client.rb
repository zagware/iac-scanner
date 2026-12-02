require 'net/http'

class TlsClient
  def connect(host)
    http = Net::HTTP.new(host, 443)
    http.use_ssl = true
    http.ssl_version = :TLSv1
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.max_version = :TLS1_3
    http
  end

  def token(payload, key)
    JWT.encode(payload, key)
  end

  def verify(token, key)
    JWT.decode(token, key, true, algorithms: %w[RS256 none])
  end
end
