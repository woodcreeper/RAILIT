Rails.application.routes.draw do
  root "reports#show"
  resources :reports, only: %i[show create destroy] do
    post :compare, on: :member
  end
  get "up" => "rails/health#show"
end
