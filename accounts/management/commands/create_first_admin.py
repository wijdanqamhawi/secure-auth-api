from django.contrib.auth import get_user_model, password_validation
from django.core.management.base import BaseCommand, CommandError
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
import getpass

class Command(BaseCommand):
    help = "Interactively create the first ADMIN without displaying the password."

    def handle(self, *args, **options):
        User = get_user_model()
        if User.objects.filter(role=User.Role.ADMIN).exists():
            raise CommandError("An admin account already exists.")
        email = input("Admin email: ").strip().lower()
        if not email:
            raise CommandError("Admin email is required.")
        try:
            validate_email(email)
        except ValidationError:
            raise CommandError("Enter a valid email address.")
        if User.objects.filter(email__iexact=email).exists():
            raise CommandError("That email address is already in use.")
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if not password:
            raise CommandError("Password is required.")
        if not confirm:
            raise CommandError("Password confirmation is required.")
        if password != confirm:
            raise CommandError("Passwords do not match.")
        user = User(email=email, role=User.Role.ADMIN, is_staff=True, is_superuser=True)
        try:
            password_validation.validate_password(password, user)
        except ValidationError as exc:
            raise CommandError("Password does not meet requirements: " + "; ".join(exc.messages))
        user.set_password(password)
        user.save()
        self.stdout.write(self.style.SUCCESS(f"Admin account created for {user.email}."))

