class ApplicationUserClaim < ApplicationRecord
  include CustomClaims

  belongs_to :application
  belongs_to :user

  validates :user_id, uniqueness: {scope: :application_id}
end
