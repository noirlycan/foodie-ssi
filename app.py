import os
import base64
from datetime import date
from urllib.parse import urlparse

from flask import Flask, render_template, redirect, url_for, flash, request, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash

from models import db, User, Listing, Order, CATEGORIES, CATEGORY_LABELS, CATEGORY_ICONS
from forms import RegisterForm, LoginForm, ListingForm, OrderForm

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or os.urandom(32).hex()
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(os.path.abspath(os.path.dirname(__file__)), 'marketplace.db')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

ALLOWED_IMAGE_TYPES = {'image/jpeg', 'image/png', 'image/gif', 'image/webp'}

IMAGE_MAGIC = {
    b'\x89PNG': 'image/png',
    b'\xff\xd8\xff': 'image/jpeg',
    b'GIF87a': 'image/gif',
    b'GIF89a': 'image/gif',
    b'RIFF': 'image/webp',
}

db.init_app(app)
CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per minute"],
                  storage_uri="memory://")
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Vui lòng đăng nhập để tiếp tục.'


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
    return response


@app.template_filter('mask_phone')
def mask_phone(value):
    if not value or len(value) < 4:
        return value or ''
    return value[:3] + '***' + value[-3:]


@app.template_filter('mask_email')
def mask_email(value):
    if not value or '@' not in value:
        return value or ''
    local, domain = value.split('@', 1)
    if len(local) <= 2:
        masked = local[0] + '***'
    else:
        masked = local[:2] + '***'
    return masked + '@' + domain


@app.context_processor
def inject_globals():
    pending_count = 0
    if current_user.is_authenticated:
        pending_count = Order.query.join(Listing).filter(
            Listing.user_id == current_user.id,
            Order.status == 'pending'
        ).count()
    return dict(
        pending_count=pending_count,
        CATEGORY_LABELS=CATEGORY_LABELS,
        CATEGORY_ICONS=CATEGORY_ICONS,
    )


# --- Auth ---

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegisterForm()
    if form.validate_on_submit():
        existing = User.query.filter(
            (User.username == form.username.data) | (User.email == form.email.data)
        ).first()
        if existing:
            flash('Tên đăng nhập hoặc email đã được sử dụng.', 'danger')
            return render_template('register.html', form=form)
        user = User(
            username=form.username.data,
            email=form.email.data,
            phone=form.phone.data,
            password_hash=generate_password_hash(form.password.data),
        )
        db.session.add(user)
        db.session.commit()
        flash('Đăng ký thành công! Hãy đăng nhập.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            next_page = request.args.get('next')
            if next_page and urlparse(next_page).netloc != '':
                next_page = None
            return redirect(next_page or url_for('index'))
        flash('Sai tên đăng nhập hoặc mật khẩu.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash('Đã đăng xuất.', 'info')
    return redirect(url_for('index'))


# --- Listings ---

@app.route('/')
def index():
    category = request.args.get('category', '')
    date_filter = request.args.get('date', '')

    query = Listing.query.filter_by(status='available')
    if category:
        query = query.filter_by(category=category)
    if date_filter:
        try:
            d = date.fromisoformat(date_filter)
            query = query.filter_by(available_date=d)
        except ValueError:
            pass
    page = request.args.get('page', 1, type=int)
    pagination = query.order_by(Listing.created_at.desc()).paginate(page=page, per_page=30, error_out=False)
    return render_template('index.html', listings=pagination.items, pagination=pagination,
                           categories=CATEGORIES,
                           selected_category=category, selected_date=date_filter)


@app.route('/user/<username>')
def user_profile(username):
    user = User.query.filter_by(username=username).first_or_404()
    page = request.args.get('page', 1, type=int)
    pagination = Listing.query.filter_by(user_id=user.id, status='available').order_by(
        Listing.created_at.desc()).paginate(page=page, per_page=30, error_out=False)
    return render_template('user_profile.html', seller=user, listings=pagination.items,
                           pagination=pagination)


def validate_image_magic(data):
    for magic, mime in IMAGE_MAGIC.items():
        if data[:len(magic)] == magic:
            return mime
    return None


def encode_image(file_storage):
    if not file_storage or not file_storage.filename:
        return None
    data = file_storage.read()
    if not data or len(data) > 2 * 1024 * 1024:
        return None
    mime = validate_image_magic(data)
    if not mime or mime not in ALLOWED_IMAGE_TYPES:
        return None
    b64 = base64.b64encode(data).decode('utf-8')
    return f"data:{mime};base64,{b64}"


@app.route('/post', methods=['GET', 'POST'])
@login_required
def post_listing():
    form = ListingForm()
    if form.validate_on_submit():
        image_data = encode_image(form.image.data)
        listing = Listing(
            user_id=current_user.id,
            category=form.category.data,
            title=form.title.data,
            description=form.description.data,
            price=form.price.data or 0,
            quantity=form.quantity.data,
            available_date=form.available_date.data,
            image_data=image_data,
        )
        db.session.add(listing)
        db.session.commit()
        flash('Đăng tin thành công!', 'success')
        return redirect(url_for('index'))
    return render_template('post_listing.html', form=form)


@app.route('/listing/<int:listing_id>')
def listing_detail(listing_id):
    listing = db.session.get(Listing, listing_id)
    if not listing:
        abort(404)
    form = OrderForm()
    return render_template('listing_detail.html', listing=listing, form=form)


@app.route('/listing/<int:listing_id>/order', methods=['POST'])
@login_required
def create_order(listing_id):
    listing = db.session.get(Listing, listing_id)
    if not listing or listing.status != 'available':
        abort(404)
    if listing.user_id == current_user.id:
        flash('Không thể đặt món của chính mình.', 'warning')
        return redirect(url_for('listing_detail', listing_id=listing_id))
    form = OrderForm()
    if form.validate_on_submit():
        remaining = listing.remaining_quantity
        if form.quantity.data > remaining:
            flash(f'Chỉ còn {remaining} sản phẩm.', 'warning')
            return redirect(url_for('listing_detail', listing_id=listing_id))
        order = Order(
            listing_id=listing.id,
            buyer_id=current_user.id,
            quantity=form.quantity.data,
            note=form.note.data,
        )
        db.session.add(order)
        db.session.flush()
        db.session.refresh(listing)
        if listing.remaining_quantity <= 0:
            listing.status = 'sold'
        db.session.commit()
        flash('Đặt hàng thành công! Liên hệ người bán để nhận.', 'success')
        return redirect(url_for('my_orders'))
    return redirect(url_for('listing_detail', listing_id=listing_id))


@app.route('/listing/<int:listing_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_listing(listing_id):
    listing = db.session.get(Listing, listing_id)
    if not listing or listing.user_id != current_user.id:
        abort(403)
    form = ListingForm(obj=listing)
    if form.validate_on_submit():
        listing.category = form.category.data
        listing.title = form.title.data
        listing.description = form.description.data
        listing.price = form.price.data or 0
        listing.quantity = form.quantity.data
        listing.available_date = form.available_date.data
        new_image = encode_image(form.image.data)
        if new_image:
            listing.image_data = new_image
        db.session.commit()
        flash('Cập nhật thành công!', 'success')
        return redirect(url_for('listing_detail', listing_id=listing.id))
    return render_template('edit_listing.html', form=form, listing=listing)


@app.route('/listing/<int:listing_id>/delete', methods=['POST'])
@login_required
def delete_listing(listing_id):
    listing = db.session.get(Listing, listing_id)
    if not listing or listing.user_id != current_user.id:
        abort(403)
    listing.status = 'cancelled'
    db.session.commit()
    flash('Đã xóa tin.', 'info')
    return redirect(url_for('my_listings'))


# --- My pages ---

@app.route('/my-listings')
@login_required
def my_listings():
    page = request.args.get('page', 1, type=int)
    pagination = Listing.query.filter_by(user_id=current_user.id).order_by(
        Listing.created_at.desc()).paginate(page=page, per_page=30, error_out=False)
    return render_template('my_listings.html', listings=pagination.items, pagination=pagination)


@app.route('/my-orders')
@login_required
def my_orders():
    page = request.args.get('page', 1, type=int)
    pagination = Order.query.filter_by(buyer_id=current_user.id).order_by(
        Order.created_at.desc()).paginate(page=page, per_page=30, error_out=False)
    return render_template('my_orders.html', orders=pagination.items, pagination=pagination)


@app.route('/order/<int:order_id>/confirm', methods=['POST'])
@login_required
def confirm_order(order_id):
    order = db.session.get(Order, order_id)
    if not order or order.listing.user_id != current_user.id:
        abort(403)
    order.status = 'confirmed'
    db.session.commit()
    flash('Đã xác nhận đơn.', 'success')
    return redirect(url_for('my_listings'))


@app.route('/order/<int:order_id>/cancel', methods=['POST'])
@login_required
def cancel_order(order_id):
    order = db.session.get(Order, order_id)
    if not order:
        abort(404)
    if order.buyer_id != current_user.id and order.listing.user_id != current_user.id:
        abort(403)
    order.status = 'cancelled'
    if order.listing.status == 'sold':
        order.listing.status = 'available'
    db.session.commit()
    flash('Đã hủy đơn.', 'info')
    return redirect(url_for('index'))


with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_DEBUG', '').lower() == 'true', port=5001)
