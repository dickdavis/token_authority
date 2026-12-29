# frozen_string_literal: true

module Api
  module V1
    class FilesUsersController < UsersController
      private

      def token_authority_resource_key
        :files
      end
    end
  end
end
