class UsersController < ApplicationController
  def index
    @users = User.where("name = '#{params[:name]}'") # expect: inj.sql
    @sorted = User.order(params[:sort]) # expect: inj.sql
  end

  def ping
    system("ping -c 1 " + params[:host]) # expect: inj.cmd
  end

  def model
    params[:type].constantize.new # expect: inj.code
  end

  def file
    send_file("/srv/files/" + params[:name]) # expect: inj.path
  end

  def fetch
    HTTParty.get(params[:url]) # expect: inj.ssrf
  end

  def go
    redirect_to params[:next] # expect: inj.redirect
  end

  def load
    Marshal.load(params[:blob]) # expect: inj.deser
  end

  def create
    User.create(params[:user].permit!) # expect: inj.massassign
  end
end
