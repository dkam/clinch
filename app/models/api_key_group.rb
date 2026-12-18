class ApiKeyGroup < ApplicationRecord
  belongs_to :api_key
  belongs_to :group
end
