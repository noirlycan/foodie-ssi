import io
import unittest
from datetime import date

from werkzeug.security import generate_password_hash

from app import app, limiter
from models import db, User, Listing, Order


class BaseTestCase(unittest.TestCase):

    def setUp(self):
        app.config['TESTING'] = True
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite://'
        app.config['WTF_CSRF_ENABLED'] = False
        limiter.enabled = False
        self.client = app.test_client()
        with app.app_context():
            db.create_all()

    def tearDown(self):
        with app.app_context():
            db.session.remove()
            db.drop_all()
        limiter.enabled = True

    def create_user(self, username='user1', email='user1@test.com',
                    password='123456', phone='0901234567'):
        with app.app_context():
            user = User(
                username=username,
                email=email,
                password_hash=generate_password_hash(password),
                phone=phone,
            )
            db.session.add(user)
            db.session.commit()
            return user.id

    def login(self, username='user1', password='123456'):
        return self.client.post('/login', data={
            'username': username,
            'password': password,
        }, follow_redirects=True)

    def create_listing(self, user_id, title='Thẻ cơm trưa', category='the_com',
                       price=0, quantity=1):
        with app.app_context():
            listing = Listing(
                user_id=user_id,
                category=category,
                title=title,
                price=price,
                quantity=quantity,
                available_date=date(2026, 7, 10),
            )
            db.session.add(listing)
            db.session.commit()
            return listing.id


# --- Auth ---

class TestRegister(BaseTestCase):

    def test_register_page_loads(self):
        r = self.client.get('/register')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Đăng ký', r.data.decode())

    def test_register_success(self):
        r = self.client.post('/register', data={
            'username': 'newuser',
            'email': 'new@test.com',
            'phone': '0901111111',
            'password': '123456',
            'confirm': '123456',
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn('Đăng ký thành công', r.data.decode())
        with app.app_context():
            self.assertIsNotNone(User.query.filter_by(username='newuser').first())

    def test_register_duplicate_username(self):
        self.create_user()
        r = self.client.post('/register', data={
            'username': 'user1',
            'email': 'other@test.com',
            'password': '123456',
            'confirm': '123456',
        }, follow_redirects=True)
        self.assertIn('đã được sử dụng', r.data.decode())

    def test_register_duplicate_email(self):
        self.create_user()
        r = self.client.post('/register', data={
            'username': 'other',
            'email': 'user1@test.com',
            'password': '123456',
            'confirm': '123456',
        }, follow_redirects=True)
        self.assertIn('đã được sử dụng', r.data.decode())

    def test_register_no_username_enumeration(self):
        self.create_user()
        r1 = self.client.post('/register', data={
            'username': 'user1', 'email': 'x@test.com',
            'password': '123456', 'confirm': '123456',
        }, follow_redirects=True)
        r2 = self.client.post('/register', data={
            'username': 'other', 'email': 'user1@test.com',
            'password': '123456', 'confirm': '123456',
        }, follow_redirects=True)
        msg1 = [m for m in r1.data.decode().split('\n') if 'đã được sử dụng' in m]
        msg2 = [m for m in r2.data.decode().split('\n') if 'đã được sử dụng' in m]
        self.assertEqual(msg1, msg2)

    def test_register_password_mismatch(self):
        r = self.client.post('/register', data={
            'username': 'newuser',
            'email': 'new@test.com',
            'password': '123456',
            'confirm': '654321',
        }, follow_redirects=True)
        self.assertIn('Mật khẩu không khớp', r.data.decode())

    def test_register_short_password(self):
        r = self.client.post('/register', data={
            'username': 'newuser',
            'email': 'new@test.com',
            'password': '123',
            'confirm': '123',
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertIsNone(User.query.filter_by(username='newuser').first())


class TestLogin(BaseTestCase):

    def test_login_page_loads(self):
        r = self.client.get('/login')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Đăng nhập', r.data.decode())

    def test_login_success(self):
        self.create_user()
        r = self.login()
        self.assertEqual(r.status_code, 200)
        self.assertIn('user1', r.data.decode())

    def test_login_wrong_password(self):
        self.create_user()
        r = self.client.post('/login', data={
            'username': 'user1',
            'password': 'wrongpass',
        }, follow_redirects=True)
        self.assertIn('Sai tên đăng nhập hoặc mật khẩu', r.data.decode())

    def test_login_nonexistent_user(self):
        r = self.client.post('/login', data={
            'username': 'nobody',
            'password': '123456',
        }, follow_redirects=True)
        self.assertIn('Sai tên đăng nhập hoặc mật khẩu', r.data.decode())

    def test_login_blocks_open_redirect(self):
        self.create_user()
        r = self.client.post('/login?next=https://evil.com', data={
            'username': 'user1',
            'password': '123456',
        })
        self.assertEqual(r.status_code, 302)
        self.assertNotIn('evil.com', r.headers['Location'])

    def test_login_allows_relative_redirect(self):
        self.create_user()
        r = self.client.post('/login?next=/my-listings', data={
            'username': 'user1',
            'password': '123456',
        })
        self.assertEqual(r.status_code, 302)
        self.assertIn('/my-listings', r.headers['Location'])


class TestLogout(BaseTestCase):

    def test_logout(self):
        self.create_user()
        self.login()
        r = self.client.post('/logout', follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn('Đã đăng xuất', r.data.decode())

    def test_logout_rejects_get(self):
        self.create_user()
        self.login()
        r = self.client.get('/logout')
        self.assertEqual(r.status_code, 405)

    def test_logout_requires_login(self):
        r = self.client.post('/logout', follow_redirects=True)
        self.assertIn('Đăng nhập', r.data.decode())


# --- Listings ---

class TestIndex(BaseTestCase):

    def test_index_loads(self):
        r = self.client.get('/')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Tạp hoá nhỏ MDP', r.data.decode())

    def test_index_shows_listings(self):
        uid = self.create_user()
        self.create_listing(uid, title='Bánh mì chả cá')
        r = self.client.get('/')
        self.assertIn('Bánh mì chả cá', r.data.decode())

    def test_index_filter_by_category(self):
        uid = self.create_user()
        self.create_listing(uid, title='Thẻ cơm', category='the_com')
        self.create_listing(uid, title='Nước cam', category='nuoc_uong')
        r = self.client.get('/?category=the_com')
        self.assertIn('Thẻ cơm', r.data.decode())
        self.assertNotIn('Nước cam', r.data.decode())

    def test_index_filter_by_date(self):
        uid = self.create_user()
        self.create_listing(uid, title='Cơm gà xối mỡ')
        r = self.client.get('/?date=2026-07-10')
        self.assertIn('Cơm gà xối mỡ', r.data.decode())
        r = self.client.get('/?date=2026-07-11')
        self.assertNotIn('Cơm gà xối mỡ', r.data.decode())

    def test_index_hides_cancelled(self):
        uid = self.create_user()
        lid = self.create_listing(uid, title='Đã hủy')
        with app.app_context():
            listing = db.session.get(Listing, lid)
            listing.status = 'cancelled'
            db.session.commit()
        r = self.client.get('/')
        self.assertNotIn('Đã hủy', r.data.decode())


class TestPostListing(BaseTestCase):

    def test_post_requires_login(self):
        r = self.client.get('/post', follow_redirects=True)
        self.assertIn('Đăng nhập', r.data.decode())

    def test_post_listing_success(self):
        self.create_user()
        self.login()
        r = self.client.post('/post', data={
            'category': 'the_com',
            'title': 'Thẻ cơm thứ 6',
            'description': 'Pass lại',
            'price': '0',
            'quantity': '1',
            'available_date': '2026-07-10',
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(Listing.query.count(), 1)
            self.assertEqual(Listing.query.first().title, 'Thẻ cơm thứ 6')

    def test_post_listing_with_image(self):
        self.create_user()
        self.login()
        fake_image = io.BytesIO(b'\x89PNG\r\n\x1a\n' + b'\x00' * 100)
        r = self.client.post('/post', data={
            'category': 'banh_ngot',
            'title': 'Bánh kem',
            'price': '50000',
            'quantity': '2',
            'image': (fake_image, 'cake.png', 'image/png'),
        }, follow_redirects=True, content_type='multipart/form-data')
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            listing = Listing.query.first()
            self.assertIsNotNone(listing)
            self.assertIn('data:image/png;base64,', listing.image_data)

    def test_post_listing_missing_title(self):
        self.create_user()
        self.login()
        r = self.client.post('/post', data={
            'category': 'the_com',
            'title': '',
            'price': '0',
            'quantity': '1',
        }, follow_redirects=True)
        with app.app_context():
            self.assertEqual(Listing.query.count(), 0)


class TestListingDetail(BaseTestCase):

    def test_detail_page(self):
        uid = self.create_user()
        lid = self.create_listing(uid, title='Nước ép cam')
        r = self.client.get(f'/listing/{lid}')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Nước ép cam', r.data.decode())
        self.assertIn('Thông tin người bán', r.data.decode())

    def test_detail_hides_contact_for_anonymous(self):
        uid = self.create_user(phone='0901234567', email='seller@test.com')
        lid = self.create_listing(uid)
        r = self.client.get(f'/listing/{lid}')
        body = r.data.decode()
        self.assertNotIn('0901234567', body)
        self.assertNotIn('seller@test.com', body)
        self.assertIn('Đăng nhập', body)

    def test_detail_shows_contact_for_authenticated(self):
        uid = self.create_user(phone='0901234567', email='user1@test.com')
        lid = self.create_listing(uid)
        self.login()
        r = self.client.get(f'/listing/{lid}')
        body = r.data.decode()
        self.assertIn('0901234567', body)
        self.assertIn('user1@test.com', body)

    def test_detail_404(self):
        r = self.client.get('/listing/999')
        self.assertEqual(r.status_code, 404)


class TestEditListing(BaseTestCase):

    def test_edit_success(self):
        uid = self.create_user()
        lid = self.create_listing(uid, title='Cũ')
        self.login()
        r = self.client.post(f'/listing/{lid}/edit', data={
            'category': 'the_com',
            'title': 'Mới',
            'price': '10000',
            'quantity': '1',
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).title, 'Mới')

    def test_edit_forbidden_other_user(self):
        uid1 = self.create_user('user1', 'u1@test.com')
        self.create_user('user2', 'u2@test.com')
        lid = self.create_listing(uid1)
        self.login('user2')
        r = self.client.post(f'/listing/{lid}/edit', data={
            'category': 'the_com',
            'title': 'Hack',
            'price': '0',
            'quantity': '1',
        })
        self.assertEqual(r.status_code, 403)

    def test_edit_with_new_image(self):
        uid = self.create_user()
        lid = self.create_listing(uid)
        self.login()
        fake_image = io.BytesIO(b'\xff\xd8\xff\xe0' + b'\x00' * 50)
        r = self.client.post(f'/listing/{lid}/edit', data={
            'category': 'the_com',
            'title': 'Có ảnh',
            'price': '0',
            'quantity': '1',
            'image': (fake_image, 'photo.jpg', 'image/jpeg'),
        }, follow_redirects=True, content_type='multipart/form-data')
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertIn('data:image/jpeg;base64,', db.session.get(Listing, lid).image_data)


class TestDeleteListing(BaseTestCase):

    def test_delete_success(self):
        uid = self.create_user()
        lid = self.create_listing(uid)
        self.login()
        r = self.client.post(f'/listing/{lid}/delete', follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).status, 'cancelled')

    def test_delete_forbidden_other_user(self):
        uid1 = self.create_user('user1', 'u1@test.com')
        self.create_user('user2', 'u2@test.com')
        lid = self.create_listing(uid1)
        self.login('user2')
        r = self.client.post(f'/listing/{lid}/delete')
        self.assertEqual(r.status_code, 403)


# --- Orders ---

class TestCreateOrder(BaseTestCase):

    def test_order_success(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=3)
        self.login('buyer')
        r = self.client.post(f'/listing/{lid}/order', data={
            'quantity': '2',
            'note': 'Nhận lúc 12h',
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            order = Order.query.first()
            self.assertIsNotNone(order)
            self.assertEqual(order.quantity, 2)
            self.assertEqual(order.note, 'Nhận lúc 12h')
            self.assertEqual(order.status, 'pending')

    def test_order_auto_sold_when_quantity_exhausted(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=1)
        self.login('buyer')
        self.client.post(f'/listing/{lid}/order', data={
            'quantity': '1',
        }, follow_redirects=True)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).status, 'sold')

    def test_order_cannot_buy_own_listing(self):
        uid = self.create_user()
        lid = self.create_listing(uid)
        self.login()
        r = self.client.post(f'/listing/{lid}/order', data={
            'quantity': '1',
        }, follow_redirects=True)
        self.assertIn('Không thể đặt món của chính mình', r.data.decode())
        with app.app_context():
            self.assertEqual(Order.query.count(), 0)

    def test_order_exceeds_quantity(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=1)
        self.login('buyer')
        r = self.client.post(f'/listing/{lid}/order', data={
            'quantity': '5',
        }, follow_redirects=True)
        self.assertIn('Chỉ còn', r.data.decode())
        with app.app_context():
            self.assertEqual(Order.query.count(), 0)

    def test_order_on_sold_listing(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            listing = db.session.get(Listing, lid)
            listing.status = 'sold'
            db.session.commit()
        self.login('buyer')
        r = self.client.post(f'/listing/{lid}/order', data={'quantity': '1'})
        self.assertEqual(r.status_code, 404)

    def test_order_requires_login(self):
        uid = self.create_user()
        lid = self.create_listing(uid)
        r = self.client.post(f'/listing/{lid}/order', data={'quantity': '1'},
                             follow_redirects=True)
        self.assertIn('Đăng nhập', r.data.decode())


class TestConfirmOrder(BaseTestCase):

    def test_confirm_order(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('seller')
        r = self.client.post(f'/order/{oid}/confirm', follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(db.session.get(Order, oid).status, 'confirmed')

    def test_confirm_forbidden_for_buyer(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('buyer')
        r = self.client.post(f'/order/{oid}/confirm')
        self.assertEqual(r.status_code, 403)


class TestCancelOrder(BaseTestCase):

    def test_cancel_by_buyer(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('buyer')
        r = self.client.post(f'/order/{oid}/cancel', follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(db.session.get(Order, oid).status, 'cancelled')

    def test_cancel_by_seller(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('seller')
        r = self.client.post(f'/order/{oid}/cancel', follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        with app.app_context():
            self.assertEqual(db.session.get(Order, oid).status, 'cancelled')

    def test_cancel_restores_listing_status(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=1)
        with app.app_context():
            listing = db.session.get(Listing, lid)
            listing.status = 'sold'
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('buyer')
        self.client.post(f'/order/{oid}/cancel', follow_redirects=True)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).status, 'available')

    def test_cancel_forbidden_third_party(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        self.create_user('third', 'third@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('third')
        r = self.client.post(f'/order/{oid}/cancel')
        self.assertEqual(r.status_code, 403)


# --- My pages ---

class TestMyPages(BaseTestCase):

    def test_my_listings_page(self):
        uid = self.create_user()
        self.create_listing(uid, title='Tin của tôi')
        self.login()
        r = self.client.get('/my-listings')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Tin của tôi', r.data.decode())

    def test_my_listings_only_own(self):
        uid1 = self.create_user('user1', 'u1@test.com')
        uid2 = self.create_user('user2', 'u2@test.com')
        self.create_listing(uid1, title='Tin user1')
        self.create_listing(uid2, title='Tin user2')
        self.login('user1')
        r = self.client.get('/my-listings')
        self.assertIn('Tin user1', r.data.decode())
        self.assertNotIn('Tin user2', r.data.decode())

    def test_my_orders_page(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, title='Nước ép')
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
        self.login('buyer')
        r = self.client.get('/my-orders')
        self.assertEqual(r.status_code, 200)
        self.assertIn('Nước ép', r.data.decode())

    def test_my_pages_require_login(self):
        for url in ['/my-listings', '/my-orders']:
            r = self.client.get(url, follow_redirects=True)
            self.assertIn('Đăng nhập', r.data.decode())


# --- User profile ---

class TestUserProfile(BaseTestCase):

    def test_profile_page_loads(self):
        uid = self.create_user()
        self.create_listing(uid, title='Bánh kem')
        r = self.client.get('/user/user1')
        self.assertEqual(r.status_code, 200)
        self.assertIn('user1', r.data.decode())
        self.assertIn('Bánh kem', r.data.decode())

    def test_profile_404_unknown_user(self):
        r = self.client.get('/user/nobody')
        self.assertEqual(r.status_code, 404)

    def test_profile_hides_contact_for_anonymous(self):
        self.create_user(phone='0901234567', email='user1@test.com')
        r = self.client.get('/user/user1')
        body = r.data.decode()
        self.assertNotIn('0901234567', body)
        self.assertNotIn('user1@test.com', body)
        self.assertIn('Đăng nhập', body)

    def test_profile_shows_contact_for_authenticated(self):
        self.create_user(phone='0901234567', email='user1@test.com')
        self.create_user('viewer', 'viewer@test.com')
        self.login('viewer')
        r = self.client.get('/user/user1')
        body = r.data.decode()
        self.assertIn('0901234567', body)
        self.assertIn('user1@test.com', body)

    def test_profile_only_shows_available_listings(self):
        uid = self.create_user()
        self.create_listing(uid, title='Còn hàng')
        lid2 = self.create_listing(uid, title='Đã hủy')
        with app.app_context():
            listing = db.session.get(Listing, lid2)
            listing.status = 'cancelled'
            db.session.commit()
        r = self.client.get('/user/user1')
        body = r.data.decode()
        self.assertIn('Còn hàng', body)
        self.assertNotIn('Đã hủy', body)


# --- Models ---

class TestModels(BaseTestCase):

    def test_remaining_quantity(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=5)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=2, status='confirmed')
            db.session.add(order)
            db.session.commit()
            listing = db.session.get(Listing, lid)
            self.assertEqual(listing.remaining_quantity, 3)

    def test_remaining_ignores_cancelled(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        lid = self.create_listing(seller_id, quantity=5)
        with app.app_context():
            o1 = Order(listing_id=lid, buyer_id=buyer_id, quantity=2, status='confirmed')
            o2 = Order(listing_id=lid, buyer_id=buyer_id, quantity=1, status='cancelled')
            db.session.add_all([o1, o2])
            db.session.commit()
            listing = db.session.get(Listing, lid)
            self.assertEqual(listing.remaining_quantity, 3)

    def test_category_label_and_icon(self):
        uid = self.create_user()
        lid = self.create_listing(uid, category='nuoc_uong')
        with app.app_context():
            listing = db.session.get(Listing, lid)
            self.assertEqual(listing.category_label, 'Nước uống')
            self.assertEqual(listing.category_icon, 'bi-cup-straw')


# --- Image encoding ---

class TestEncodeImage(BaseTestCase):

    def test_encode_rejects_non_image(self):
        from app import encode_image
        from werkzeug.datastructures import FileStorage
        f = FileStorage(stream=io.BytesIO(b'not an image'), filename='test.txt',
                        content_type='text/plain')
        self.assertIsNone(encode_image(f))

    def test_encode_rejects_spoofed_content_type(self):
        from app import encode_image
        from werkzeug.datastructures import FileStorage
        f = FileStorage(stream=io.BytesIO(b'not an image'), filename='fake.png',
                        content_type='image/png')
        self.assertIsNone(encode_image(f))

    def test_encode_empty_file(self):
        from app import encode_image
        from werkzeug.datastructures import FileStorage
        f = FileStorage(stream=io.BytesIO(b''), filename='', content_type='')
        self.assertIsNone(encode_image(f))

    def test_encode_valid_image(self):
        from app import encode_image
        from werkzeug.datastructures import FileStorage
        data = b'\x89PNG\r\n\x1a\n' + b'\x00' * 50
        f = FileStorage(stream=io.BytesIO(data), filename='test.png',
                        content_type='image/png')
        result = encode_image(f)
        self.assertIsNotNone(result)
        self.assertTrue(result.startswith('data:image/png;base64,'))


# --- Security headers ---

class TestSecurityHeaders(BaseTestCase):

    def test_security_headers_present(self):
        r = self.client.get('/')
        self.assertEqual(r.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(r.headers.get('X-Frame-Options'), 'DENY')
        self.assertEqual(r.headers.get('Referrer-Policy'), 'strict-origin-when-cross-origin')
        self.assertIn('geolocation=()', r.headers.get('Permissions-Policy', ''))


# --- Mask filters ---

class TestMaskFilters(BaseTestCase):

    def test_mask_phone(self):
        from app import mask_phone
        self.assertEqual(mask_phone('0901234567'), '090***567')

    def test_mask_email(self):
        from app import mask_email
        self.assertEqual(mask_email('buyer@test.com'), 'bu***@test.com')

    def test_mask_phone_short(self):
        from app import mask_phone
        self.assertEqual(mask_phone('123'), '123')

    def test_mask_email_short_local(self):
        from app import mask_email
        self.assertEqual(mask_email('a@b.com'), 'a***@b.com')

    def test_my_listings_shows_masked_buyer_info(self):
        seller_id = self.create_user('seller', 'seller@test.com', phone='0900000000')
        buyer_id = self.create_user('buyer', 'buyer@test.com', phone='0901234567')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
        self.login('seller')
        r = self.client.get('/my-listings')
        body = r.data.decode()
        self.assertNotIn('0901234567', body)
        self.assertIn('090***567', body)
        self.assertNotIn('buyer@test.com', body)
        self.assertIn('bu***@test.com', body)


# --- IDOR tests ---

class TestIDOR(BaseTestCase):

    def test_cannot_edit_other_users_listing(self):
        uid1 = self.create_user('owner', 'owner@test.com')
        self.create_user('attacker', 'attacker@test.com')
        lid = self.create_listing(uid1, title='Original')
        self.login('attacker')
        r = self.client.get(f'/listing/{lid}/edit')
        self.assertEqual(r.status_code, 403)
        r = self.client.post(f'/listing/{lid}/edit', data={
            'category': 'the_com', 'title': 'Hacked', 'price': '0', 'quantity': '1',
        })
        self.assertEqual(r.status_code, 403)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).title, 'Original')

    def test_cannot_delete_other_users_listing(self):
        uid1 = self.create_user('owner', 'owner@test.com')
        self.create_user('attacker', 'attacker@test.com')
        lid = self.create_listing(uid1)
        self.login('attacker')
        r = self.client.post(f'/listing/{lid}/delete')
        self.assertEqual(r.status_code, 403)
        with app.app_context():
            self.assertEqual(db.session.get(Listing, lid).status, 'available')

    def test_cannot_confirm_other_sellers_order(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        self.create_user('attacker', 'attacker@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('attacker')
        r = self.client.post(f'/order/{oid}/confirm')
        self.assertEqual(r.status_code, 403)
        with app.app_context():
            self.assertEqual(db.session.get(Order, oid).status, 'pending')

    def test_cannot_cancel_other_users_order(self):
        seller_id = self.create_user('seller', 'seller@test.com')
        buyer_id = self.create_user('buyer', 'buyer@test.com')
        self.create_user('attacker', 'attacker@test.com')
        lid = self.create_listing(seller_id)
        with app.app_context():
            order = Order(listing_id=lid, buyer_id=buyer_id, quantity=1)
            db.session.add(order)
            db.session.commit()
            oid = order.id
        self.login('attacker')
        r = self.client.post(f'/order/{oid}/cancel')
        self.assertEqual(r.status_code, 403)
        with app.app_context():
            self.assertEqual(db.session.get(Order, oid).status, 'pending')


if __name__ == '__main__':
    unittest.main()
