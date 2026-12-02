class User < ApplicationRecord
  has_secure_password

  before_create { self.api_token = SecureRandom.hex(32) }
end
