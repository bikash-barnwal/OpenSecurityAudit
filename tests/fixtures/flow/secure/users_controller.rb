class UsersController < ApplicationController
  def index
    @users = User.where("name = ?", params[:name])
    @page = User.where("id > #{params[:after].to_i}")
  end

  def ping
    system("ping", "-c", "1", "127.0.0.1")
  end

  def file
    send_file("/srv/files/" + File.basename(params[:name]))
  end

  def go
    redirect_to root_path
  end

  def create
    User.create(params.require(:user).permit(:name, :email))
  end
end
