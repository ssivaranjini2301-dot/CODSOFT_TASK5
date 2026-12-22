
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session
)
from supabase import create_client
from dotenv import load_dotenv
from functools import wraps
from flask_session import Session
import os

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

if not app.secret_key or not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError("Check your .env file.")

# SESSION CONFIGURATION
app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_FILE_DIR"] = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    ".flask_session"
)
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_USE_SIGNER"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

Session(app)

supabase = create_client(SUPABASE_URL, SUPABASE_KEY)


# AUTHENTICATED CLIENT
def get_authenticated_client():
    access_token = session.get("access_token")
    refresh_token = session.get("refresh_token")

    if not access_token or not refresh_token:
        return None

    client = create_client(SUPABASE_URL, SUPABASE_KEY)
    client.auth.set_session(access_token, refresh_token)
    return client


# LOGIN PROTECTION
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# ROLE PROTECTION
def role_required(*roles):
    def decorator(function):
        @wraps(function)
        @login_required
        def wrapper(*args, **kwargs):
            if session.get("role") not in roles:
                return "Access denied", 403
            return function(*args, **kwargs)
        return wrapper
    return decorator


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        try:
            result = supabase.auth.sign_in_with_password({
                "email": email,
                "password": password
            })

            user = result.user
            auth_session = result.session

            if not user or not auth_session:
                flash("Login failed.")
                return render_template("login.html")

            client = create_client(SUPABASE_URL, SUPABASE_KEY)
            client.auth.set_session(
                auth_session.access_token,
                auth_session.refresh_token
            )

            profile_result = (
                client.table("profiles")
                .select("*")
                .eq("id", user.id)
                .execute()
            )

            if not profile_result.data:
                flash("User profile not found.")
                return render_template("login.html")

            profile = profile_result.data[0]

            if profile["role"] == "student" and not profile.get("student_id"):
                flash("Student record is not linked to this account.")
                return render_template("login.html")

            session.clear()
            session["user_id"] = user.id
            session["role"] = profile["role"]
            session["name"] = profile["full_name"]
            session["student_id"] = profile.get("student_id")
            session["access_token"] = auth_session.access_token
            session["refresh_token"] = auth_session.refresh_token

            flash("Login successful!")
            return redirect(url_for("home"))

        except Exception as error:
            print("Login error:", error)
            flash("Invalid login details.")

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
@login_required
def logout():
    try:
        client = get_authenticated_client()
        if client:
            client.auth.sign_out()
    except Exception as error:
        print("Logout error:", error)

    session.clear()
    flash("Logged out successfully.")
    return redirect(url_for("login"))


# DASHBOARD
@app.route("/")
@login_required
def home():
    try:
        client = get_authenticated_client()

        if not client:
            session.clear()
            return redirect(url_for("login"))

        result = (
            client.table("students")
            .select("*")
            .order("id")
            .execute()
        )

        return render_template(
            "index.html",
            students=result.data or [],
            role=session["role"],
            name=session["name"]
        )

    except Exception as error:
        print("Dashboard error:", error)
        return "Unable to load student records.", 500


# ADD STUDENT
@app.route("/add", methods=["POST"])
@role_required("admin", "teacher")
def add_student():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        student = {
            "name": request.form.get("name", "").strip(),
            "email": request.form.get("email", "").strip(),
            "course": request.form.get("course", "").strip()
        }

        if not all(student.values()):
            flash("Please fill in all details.")
            return redirect(url_for("home"))

        result = client.rpc("add_student", {
            "p_name": student["name"],
            "p_email": student["email"],
            "p_course": student["course"]
        }).execute()

        print("Added student ID:", result.data)
        flash("Student added successfully!")

    except Exception as error:
        print("Add student error:", error)
        flash("Unable to add student. Check terminal.")

    return redirect(url_for("home"))


# EDIT STUDENT PAGE
@app.route("/edit/<int:student_id>")
@role_required("admin", "teacher")
def edit_student(student_id):
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        result = (
            client.table("students")
            .select("*")
            .eq("id", student_id)
            .execute()
        )

        if not result.data:
            return "Student not found.", 404

        return render_template(
            "edit.html",
            student=result.data[0]
        )

    except Exception as error:
        print("Edit page error:", error)
        return "Unable to open student record.", 500


# UPDATE STUDENT
@app.route("/update/<int:student_id>", methods=["POST"])
@role_required("admin", "teacher")
def update_student(student_id):
    try:
        client = get_authenticated_client()

        if not client:
            flash("Please log in again.")
            return redirect(url_for("login"))

        updated_data = {
            "name": request.form.get("name", "").strip(),
            "email": request.form.get("email", "").strip(),
            "course": request.form.get("course", "").strip()
        }

        if not all(updated_data.values()):
            flash("Please fill in all details.")
            return redirect(
                url_for("edit_student", student_id=student_id)
            )

        result = (
            client.table("students")
            .update(updated_data)
            .eq("id", student_id)
            .execute()
        )

        if result.data:
            flash("Student updated successfully!")
        else:
            flash("Update failed. No student record was changed.")

    except Exception as error:
        print("Update student error:", error)
        flash("Unable to update student. Check terminal.")

    return redirect(url_for("home"))


# DELETE STUDENT
@app.route("/delete/<int:student_id>", methods=["POST"])
@role_required("admin")
def delete_student(student_id):
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        result = (
            client.table("students")
            .delete()
            .eq("id", student_id)
            .execute()
        )

        if result.data:
            flash("Student deleted successfully!")
        else:
            flash("Student was not deleted.")

    except Exception as error:
        print("Delete student error:", error)
        flash("Unable to delete student.")

    return redirect(url_for("home"))


# COURSES PAGE
@app.route("/courses")
@login_required
def courses():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        result = (
            client.table("courses")
            .select("*")
            .order("id")
            .execute()
        )

        return render_template(
            "courses.html",
            courses=result.data or [],
            role=session["role"],
            name=session["name"]
        )

    except Exception as error:
        print("Courses error:", error)
        return "Unable to load courses.", 500


# ADD COURSE
@app.route("/courses/add", methods=["POST"])
@role_required("admin", "teacher")
def add_course():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        course = {
            "course_name": request.form.get(
                "course_name", ""
            ).strip(),
            "course_code": request.form.get(
                "course_code", ""
            ).strip(),
            "description": request.form.get(
                "description", ""
            ).strip()
        }

        if not course["course_name"] or not course["course_code"]:
            flash("Course name and course code are required.")
            return redirect(url_for("courses"))

        result = client.table("courses").insert(course).execute()

        if result.data:
            flash("Course added successfully!")
        else:
            flash("Course was not added.")

    except Exception as error:
        print("Add course error:", error)
        flash("Unable to add course. Check terminal.")

    return redirect(url_for("courses"))


# UPDATE COURSE
@app.route("/courses/update/<int:course_id>", methods=["POST"])
@role_required("admin", "teacher")
def update_course(course_id):
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        updated_data = {
            "course_name": request.form.get(
                "course_name", ""
            ).strip(),
            "course_code": request.form.get(
                "course_code", ""
            ).strip(),
            "description": request.form.get(
                "description", ""
            ).strip()
        }

        if not updated_data["course_name"] or not updated_data["course_code"]:
            flash("Course name and code are required.")
            return redirect(url_for("courses"))

        result = (
            client.table("courses")
            .update(updated_data)
            .eq("id", course_id)
            .execute()
        )

        if result.data:
            flash("Course updated successfully!")
        else:
            flash("Course update failed.")

    except Exception as error:
        print("Update course error:", error)
        flash("Unable to update course. Check terminal.")

    return redirect(url_for("courses"))


# DELETE COURSE
@app.route("/courses/delete/<int:course_id>", methods=["POST"])
@role_required("admin", "teacher")
def delete_course(course_id):
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        result = (
            client.table("courses")
            .delete()
            .eq("id", course_id)
            .execute()
        )

        if result.data:
            flash("Course deleted successfully!")
        else:
            flash("Course deletion failed.")

    except Exception as error:
        print("Delete course error:", error)
        flash("Unable to delete course. Check terminal.")

    return redirect(url_for("courses"))


# ATTENDANCE PAGE
@app.route("/attendance")
@role_required("admin", "teacher", "student")
def attendance_page():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        role = session["role"]

        students_result = (
            client.table("students")
            .select("id, name")
            .order("name")
            .execute()
        )

        courses_result = (
            client.table("courses")
            .select("id, course_name")
            .order("course_name")
            .execute()
        )

        attendance_query = (
            client.table("attendance")
            .select(
                "id, student_id, attendance_date, status, "
                "students(name), courses(course_name)"
            )
        )

        if role == "student":
            attendance_query = attendance_query.eq(
                "student_id", session["student_id"]
            )

        attendance_result = (
            attendance_query
            .order("attendance_date", desc=True)
            .execute()
        )

        records = []

        for item in attendance_result.data or []:
            student_info = item.get("students") or {}
            course_info = item.get("courses") or {}

            records.append({
                "student_name": student_info.get("name", ""),
                "course_name": course_info.get("course_name", ""),
                "attendance_date": item["attendance_date"],
                "status": item["status"]
            })

        return render_template(
            "attendance.html",
            students=students_result.data or [],
            courses=courses_result.data or [],
            attendance=records,
            role=role
        )

    except Exception as error:
        print("Attendance page error:", error)
        return "Unable to load attendance. Check terminal.", 500


# SAVE ATTENDANCE
@app.route("/attendance/add", methods=["POST"])
@role_required("admin", "teacher")
def add_attendance():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        student_id = request.form.get("student_id")
        course_id = request.form.get("course_id")
        attendance_date = request.form.get("attendance_date")
        status = request.form.get("status")

        if not all([student_id, course_id, attendance_date, status]):
            flash("Please fill in all attendance details.")
            return redirect(url_for("attendance_page"))

        if status not in ["Present", "Absent", "Late"]:
            flash("Invalid attendance status.")
            return redirect(url_for("attendance_page"))

        result = client.table("attendance").insert({
            "student_id": int(student_id),
            "course_id": int(course_id),
            "attendance_date": attendance_date,
            "status": status
        }).execute()

        if result.data:
            flash("Attendance saved successfully!")
        else:
            flash("Attendance was not saved.")

    except Exception as error:
        print("Add attendance error:", error)
        flash("Unable to save attendance. Check terminal.")

    return redirect(url_for("attendance_page"))


# GRADES PAGE
@app.route("/grades")
@role_required("admin", "teacher", "student")
def grades_page():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        role = session["role"]

        students_result = (
            client.table("students")
            .select("id, name")
            .order("name")
            .execute()
        )

        courses_result = (
            client.table("courses")
            .select("id, course_name")
            .order("course_name")
            .execute()
        )

        grades_query = (
            client.table("grades")
            .select(
                "id, student_id, assessment, marks_obtained, "
                "max_marks, students(name), courses(course_name)"
            )
        )

        if role == "student":
            grades_query = grades_query.eq(
                "student_id", session["student_id"]
            )

        grades_result = (
            grades_query
            .order("id", desc=True)
            .execute()
        )

        records = []

        for item in grades_result.data or []:
            student_info = item.get("students") or {}
            course_info = item.get("courses") or {}

            records.append({
                "student_name": student_info.get("name", ""),
                "course_name": course_info.get("course_name", ""),
                "assessment": item["assessment"],
                "marks_obtained": item["marks_obtained"],
                "max_marks": item["max_marks"]
            })

        return render_template(
            "grades.html",
            students=students_result.data or [],
            courses=courses_result.data or [],
            grades=records,
            role=role
        )

    except Exception as error:
        print("Grades page error:", error)
        return "Unable to load grades. Check terminal.", 500


# ADD GRADE
@app.route("/grades/add", methods=["POST"])
@role_required("admin", "teacher")
def add_grade():
    try:
        client = get_authenticated_client()

        if not client:
            return redirect(url_for("login"))

        student_id = request.form.get("student_id")
        course_id = request.form.get("course_id")
        assessment = request.form.get("assessment", "").strip()

        if not student_id or not course_id or not assessment:
            flash("Please fill in all grade details.")
            return redirect(url_for("grades_page"))

        marks = float(request.form.get("marks_obtained"))
        maximum = float(request.form.get("max_marks"))

        if marks < 0 or maximum <= 0 or marks > maximum:
            flash("Please enter valid marks.")
            return redirect(url_for("grades_page"))

        result = client.table("grades").insert({
            "student_id": int(student_id),
            "course_id": int(course_id),
            "assessment": assessment,
            "marks_obtained": marks,
            "max_marks": maximum
        }).execute()

        if result.data:
            flash("Grade saved successfully!")
        else:
            flash("Grade was not saved.")

    except (ValueError, TypeError):
        flash("Please enter valid numeric marks.")
    except Exception as error:
        print("Add grade error:", error)
        flash("Unable to save grade. Check terminal.")

    return redirect(url_for("grades_page"))


if __name__ == "__main__":
    app.run(debug=True)

