# frozen_string_literal: true

module TokenAuthority
  # Provides JWT claim validation for token models.
  #
  # This concern adds ActiveModel validation for standard JWT claims (aud, exp, iat,
  # iss, jti) and integrates with the Session model to automatically update session
  # status when tokens fail validation.
  #
  # Token models can suppress revocation for particular errors and opt out of
  # session expiration. When both callbacks run, revocation takes precedence.
  #
  # @example Including in a token model
  #   class MyToken
  #     include TokenAuthority::ClaimValidatable
  #   end
  #
  # @since 0.2.0
  module ClaimValidatable
    extend ActiveSupport::Concern

    # JWT claims that should trigger session revocation when invalid.
    # These represent security violations like wrong audience, issuer, or subject.
    REVOCABLE_CLAIMS = %i[aud iss sub].freeze

    # JWT claims that should trigger session expiration when invalid.
    # Currently only includes the exp (expiration time) claim.
    EXPIRABLE_CLAIMS = %i[exp].freeze

    included do
      include ActiveModel::Model
      include ActiveModel::Validations
      include ActiveModel::Validations::Callbacks

      class_attribute :expire_session_on_expiration, default: true
      class_attribute :revocation_suppressing_claims, instance_accessor: false, default: [].freeze

      attr_accessor :aud, :exp, :iat, :iss, :jti

      validates :jti, presence: true

      validates :exp, presence: true
      validate do
        next if exp.blank?

        errors.add(:exp, :expired) if Time.zone.now > Time.zone.at(exp)
      end

      validates :iss, presence: true, format: {with: /\A#{TokenAuthority.config.issuer_url}\z/}

      after_validation :expire_token_authority_session, if: :errors_for_expirable_claims?
      after_validation :revoke_token_authority_session, if: :errors_for_revocable_claims?
    end

    private

    def audience_matches?(expected)
      return false unless expected.is_a?(String) && !expected.empty?

      case aud
      when String
        aud == expected
      when Array
        aud.all? { |value| value.is_a?(String) && !value.empty? } && aud.include?(expected)
      else
        false
      end
    end

    def token_authority_session
      return @token_authority_session if defined?(@token_authority_session)

      @token_authority_session = TokenAuthority::Session.find_by(query_params_for_token_authority_session)
    end

    def query_params_for_token_authority_session
      {key_for_jti_query => jti}
    end

    def key_for_jti_query
      :"#{self.class.name.demodulize.underscore}_jti"
    end

    def errors_for_revocable_claims?
      return false if self.class.revocation_suppressing_claims.any? { |claim| errors.include?(claim) }
      return false if skip_token_authority_session_update?

      errors.attribute_names.intersect?(REVOCABLE_CLAIMS)
    end

    def revoke_token_authority_session
      token_authority_session.update(status: "revoked")
    end

    def errors_for_expirable_claims?
      return false if skip_token_authority_session_update?
      return false unless self.class.expire_session_on_expiration

      errors.attribute_names.intersect?(EXPIRABLE_CLAIMS)
    end

    def expire_token_authority_session
      token_authority_session.update(status: "expired")
    end

    def skip_token_authority_session_update?
      errors.blank? || errors.include?(:jti)
    end
  end
end
