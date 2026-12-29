# frozen_string_literal: true

module Api
  module V1
    class UnconfiguredUsersController < UsersController
      private

      def token_authority_resource_key
        :unknown
      end
    end
  end
end
