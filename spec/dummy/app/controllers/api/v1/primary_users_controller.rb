# frozen_string_literal: true

module Api
  module V1
    class PrimaryUsersController < UsersController
      private

      def token_authority_resource_key
        :api
      end
    end
  end
end
