# frozen_string_literal: true

require "io/console"
require "json"
require "jwt"
require "net/http"
require "time"
require "uri"

def fetch_json(uri)
  response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 5, read_timeout: 5) do |http|
    http.get(uri.request_uri)
  end
  abort "GET #{uri} returned HTTP #{response.code}" unless response.is_a?(Net::HTTPOK)
  JSON.parse(response.body)
end

abort "Usage: bundle exec ruby #{__FILE__} [ISSUER AUDIENCE] < access_token.txt" unless [0, 2].include?(ARGV.length)
issuer, audience = ARGV.empty? ? ["http://localhost:3000/", "http://localhost:3000/api/"] : ARGV

begin
  origin = URI.parse(issuer)
  local_http = origin.scheme == "http" && origin.host == "localhost"
  valid_scheme = local_http || origin.scheme == "https"
  unless valid_scheme && origin.host && !origin.userinfo && !origin.query && !origin.fragment
    abort "Use an HTTPS issuer URL (HTTP is only supported for localhost)."
  end

  input = if $stdin.tty?
    $stdin.noecho do |tty|
      warn "Paste a fresh access token, then press Enter (input hidden):"
      tty.gets
    end
  else
    $stdin.gets
  end
  token = input.to_s.strip
  abort "No access token provided." if token.empty?

  metadata = fetch_json(URI.join(origin, "/.well-known/oauth-authorization-server"))
  abort "Unexpected issuer in discovery metadata." unless metadata.fetch("issuer") == issuer.chomp("/")

  jwks_uri = if local_http
    abort "HTTP discovery should not advertise a key set URL." if metadata.key?("jwks_uri")
    warn "HTTP localhost: using the dummy app's JWKS route directly."
    URI.join(origin, "/oauth/jwks.json")
  else
    uri = URI.parse(metadata.fetch("jwks_uri"))
    abort "Expected an HTTPS key set URL." unless uri.scheme == "https" && uri.host && !uri.userinfo && !uri.fragment
    uri
  end

  jwks = fetch_json(jwks_uri)
  _, header = JWT.decode(token, nil, false)
  kid = header.fetch("kid")
  abort "Expected a nonempty signing key ID." unless kid.is_a?(String) && !kid.empty?

  matching_keys = jwks.fetch("keys").select { |key| key["kid"] == kid }
  abort "Expected exactly one published key for the token's key ID." unless matching_keys.one?
  jwk = matching_keys.first
  unless (%w[kty n e kid alg use] - jwk.keys).empty? && jwk.values_at("kty", "alg", "use") == %w[RSA RS256 sig] &&
      (jwk.keys & %w[d p q dp dq qi oth]).empty?
    abort "Expected a public RSA signing key."
  end

  claims, verified_header = JWT.decode(token, JWT::JWK.import(jwk).keypair, true,
    algorithm: "RS256", required_claims: %w[exp iss aud], verify_expiration: true,
    verify_iss: true, iss: issuer, verify_aud: true, aud: audience)

  puts <<~REPORT
    Access token verified
      JWKS URL:   #{jwks_uri}
      Signature:  #{verified_header.fetch("alg")} (key ID: #{verified_header.fetch("kid")})
      Issuer:     #{claims.fetch("iss")} (matched)
      Audience:   #{Array(claims.fetch("aud")).join(", ")} (expected: #{audience})
      Expires at: #{Time.at(claims.fetch("exp").to_i).utc.iso8601} (not expired)
  REPORT
rescue JWT::DecodeError, JWT::JWKError, JSON::ParserError, URI::InvalidURIError, KeyError,
  SocketError, SystemCallError, Timeout::Error, OpenSSL::SSL::SSLError => e
  abort "Verification failed: #{e.message}"
end
