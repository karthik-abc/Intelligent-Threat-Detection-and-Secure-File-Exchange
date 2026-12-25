"""
Database Schema Verification for Scan Report Feature
This script verifies that the database is properly configured
"""

import sqlite3

def verify_database():
    print("=" * 60)
    print("SCAN REPORT FEATURE - DATABASE VERIFICATION")
    print("=" * 60)
    
    try:
        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        
        # Check files table structure
        print("\n1. Checking 'files' table structure...")
        cursor.execute("PRAGMA table_info(files)")
        columns = cursor.fetchall()
        
        if not columns:
            print("   ❌ ERROR: 'files' table does not exist!")
            return False
        
        print("   ✅ Table exists. Columns found:")
        column_names = [col[1] for col in columns]
        for col in columns:
            print(f"      - {col[1]} ({col[2]})")
        
        # Check required columns
        required_columns = [
            'id', 'filename', 'sender', 'receiver', 'status',
            'scan_time', 'threat_score', 'detected_patterns', 'scan_status'
        ]
        
        print("\n2. Verifying required columns...")
        missing_columns = []
        for req_col in required_columns:
            if req_col in column_names:
                print(f"   ✅ {req_col}")
            else:
                print(f"   ❌ {req_col} - MISSING!")
                missing_columns.append(req_col)
        
        if missing_columns:
            print(f"\n   ❌ Missing columns: {', '.join(missing_columns)}")
            print("\n   Fix: Run app.py to auto-migrate the database")
            return False
        
        # Check if there are any records
        print("\n3. Checking for existing records...")
        cursor.execute("SELECT COUNT(*) FROM files")
        count = cursor.fetchone()[0]
        print(f"   ℹ️  Total files in database: {count}")
        
        # Show sample record if exists
        if count > 0:
            print("\n4. Sample record from database:")
            cursor.execute("""
                SELECT id, filename, sender, receiver, scan_time, 
                       threat_score, detected_patterns, scan_status
                FROM files 
                LIMIT 1
            """)
            record = cursor.fetchone()
            if record:
                print(f"      ID: {record[0]}")
                print(f"      Filename: {record[1]}")
                print(f"      Sender: {record[2]}")
                print(f"      Receiver: {record[3]}")
                print(f"      Scan Time: {record[4]}")
                print(f"      Threat Score: {record[5]}")
                print(f"      Detected Patterns: {record[6]}")
                print(f"      Scan Status: {record[7]}")
        
        # Check template location
        print("\n5. Checking template location...")
        import os
        template_path = "templates/scan_report.html"
        if os.path.exists(template_path):
            print(f"   ✅ {template_path} exists")
            file_size = os.path.getsize(template_path)
            print(f"   ℹ️  Template size: {file_size} bytes")
        else:
            print(f"   ❌ {template_path} NOT FOUND!")
            return False
        
        conn.close()
        
        print("\n" + "=" * 60)
        print("✅ ALL CHECKS PASSED - Scan Report Ready!")
        print("=" * 60)
        print("\nNext steps:")
        print("1. Start Flask app: python app.py")
        print("2. Upload a file")
        print("3. Check redirect to /scan_report/<file_id>")
        print("4. Verify scan report displays correctly")
        print("\n")
        return True
        
    except sqlite3.Error as e:
        print(f"\n❌ Database Error: {e}")
        return False
    except Exception as e:
        print(f"\n❌ Unexpected Error: {e}")
        return False

if __name__ == "__main__":
    verify_database()
