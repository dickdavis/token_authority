# frozen_string_literal: true

module TokenAuthority
  class JwksController < ActionController::API
    def show
      jwks = TokenAuthority.config.public_signing_jwks
      return head :not_found if jwks.fetch(:keys).empty?

      render json: jwks, content_type: "application/jwk-set+json"
    end
  end
end
