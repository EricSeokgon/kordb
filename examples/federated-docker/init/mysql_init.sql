CREATE TABLE IF NOT EXISTS customers (
  customer_id INT PRIMARY KEY,
  customer_name VARCHAR(64) NOT NULL,
  phone VARCHAR(32) NOT NULL,
  email VARCHAR(128) NOT NULL,
  rrn VARCHAR(20) NOT NULL,
  dept_code VARCHAR(16) NOT NULL
) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

INSERT IGNORE INTO customers (customer_id, customer_name, phone, email, rrn, dept_code) VALUES
  (101, '김민수', '010-4821-9034', 'minsu.kim@corp.kr', '900101-1234567', 'D01'),
  (102, '이서연', '010-7712-3345', 'seoyeon.lee@corp.kr', '920514-2345678', 'D02'),
  (103, '박지훈', '010-5519-2081', 'jihoon.park@corp.kr', '880923-1122334', 'D01');
