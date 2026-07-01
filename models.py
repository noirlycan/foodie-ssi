from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime, timezone

db = SQLAlchemy()

CATEGORIES = [
    ('the_com', 'Thẻ cơm'),
    ('nuoc_uong', 'Nước uống'),
    ('banh_ngot', 'Bánh ngọt'),
    ('do_an', 'Đồ ăn'),
    ('hoa_qua', 'Hoa quả'),
    ('khac', 'Khác'),
]

CATEGORY_ICONS = {
    'the_com': 'bi-ticket-perforated',
    'nuoc_uong': 'bi-cup-straw',
    'banh_ngot': 'bi-cake2',
    'do_an': 'bi-egg-fried',
    'hoa_qua': 'bi-tree',
    'khac': 'bi-box',
}

CATEGORY_LABELS = dict(CATEGORIES)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    phone = db.Column(db.String(20), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    listings = db.relationship('Listing', backref='seller', lazy='dynamic',
                               foreign_keys='Listing.user_id')
    orders = db.relationship('Order', backref='buyer', lazy='dynamic',
                             foreign_keys='Order.buyer_id')


class Listing(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    category = db.Column(db.String(20), nullable=False, default='the_com')
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    price = db.Column(db.Integer, default=0)
    quantity = db.Column(db.Integer, default=1)
    available_date = db.Column(db.Date, nullable=True)
    image_data = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default='available')
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))

    orders = db.relationship('Order', backref='listing', lazy='dynamic')

    @property
    def category_label(self):
        return CATEGORY_LABELS.get(self.category, self.category)

    @property
    def category_icon(self):
        return CATEGORY_ICONS.get(self.category, 'bi-box')

    @property
    def remaining_quantity(self):
        confirmed = db.session.query(
            db.func.coalesce(db.func.sum(Order.quantity), 0)
        ).filter(
            Order.listing_id == self.id,
            Order.status.in_(['pending', 'confirmed'])
        ).scalar()
        return self.quantity - confirmed


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    listing_id = db.Column(db.Integer, db.ForeignKey('listing.id'), nullable=False)
    buyer_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    quantity = db.Column(db.Integer, default=1)
    note = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
