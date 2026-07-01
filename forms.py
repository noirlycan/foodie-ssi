from flask_wtf import FlaskForm
from wtforms import (StringField, PasswordField, TextAreaField, SelectField,
                     IntegerField, DateField, FileField)
from wtforms.validators import DataRequired, Email, Length, EqualTo, Optional, NumberRange
from models import CATEGORIES


class RegisterForm(FlaskForm):
    username = StringField('Tên đăng nhập', validators=[DataRequired(), Length(3, 80)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    phone = StringField('Số điện thoại', validators=[Optional(), Length(max=20)])
    password = PasswordField('Mật khẩu', validators=[DataRequired(), Length(6, 128)])
    confirm = PasswordField('Nhập lại mật khẩu',
                            validators=[DataRequired(), EqualTo('password', message='Mật khẩu không khớp')])


class LoginForm(FlaskForm):
    username = StringField('Tên đăng nhập', validators=[DataRequired()])
    password = PasswordField('Mật khẩu', validators=[DataRequired()])


class ListingForm(FlaskForm):
    category = SelectField('Danh mục', choices=CATEGORIES, validators=[DataRequired()])
    title = StringField('Tiêu đề', validators=[DataRequired(), Length(max=200)])
    description = TextAreaField('Mô tả', validators=[Optional(), Length(max=1000)])
    price = IntegerField('Giá (VND, 0 = miễn phí)', default=0,
                         validators=[Optional(), NumberRange(min=0)])
    quantity = IntegerField('Số lượng', default=1,
                            validators=[DataRequired(), NumberRange(min=1)])
    available_date = DateField('Ngày có thể giao', validators=[Optional()], format='%Y-%m-%d')
    image = FileField('Ảnh sản phẩm')


class OrderForm(FlaskForm):
    quantity = IntegerField('Số lượng', default=1,
                            validators=[DataRequired(), NumberRange(min=1)])
    note = TextAreaField('Ghi chú', validators=[Optional(), Length(max=500)])
