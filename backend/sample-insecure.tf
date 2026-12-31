resource "aws_s3_bucket_public_access_block" "bad_bucket" {
  bucket = "example-bucket"
  block_public_acls = false
}

resource "aws_security_group" "bad_ssh" {
  name = "bad-ssh"

  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ebs_volume" "unencrypted" {
  availability_zone = "ap-south-1a"
  size = 10
  encrypted = false
}

resource "aws_db_instance" "public_db" {
  identifier = "test-db"
  engine = "mysql"
  instance_class = "db.t3.micro"
  storage_encrypted = false
  publicly_accessible = true
}