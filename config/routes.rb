Rails.application.routes.draw do
  root "rebuilds#new"
  get "how-to" => "guides#show", as: :guide
  get "how-to/samples/:id" => "guides#sample", as: :guide_sample
  get "inspect" => "reports#show", as: :inspect_sample
  resources :rebuilds, only: %i[create show destroy] do
    member do
      get :preview
      get :download
    end
  end
  resources :reports, only: %i[show create destroy] do
    post :compare, on: :member
  end
  get "up" => "rails/health#show"
end
