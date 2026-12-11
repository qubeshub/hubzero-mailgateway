#!/usr/bin/env python3
# @package      hubzero-mailgateway
# @file         mailproc.py
# @author       David Benham <dbenham@purdue.edu>
# @copyright    Copyright (c) 2012-2015 HUBzero Foundation, LLC.
# @license      http://opensource.org/licenses/MIT MIT
#
# Copyright (c) 2012-2015 HUBzero Foundation, LLC.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.
#
# HUBzero is a registered trademark of HUBzero Foundation, LLC.
#

# Python 3 port. Shared helpers for the hub mail gateway scripts, which exim
# runs as pipe transports (see exim4/conf.d).

import base64
import configparser
import datetime
import email
import email.header
import email.utils
import errno
import fcntl
import hashlib
import os
import random
import re
import smtplib
import subprocess
import sys
import tempfile
import time
import traceback
from email.header import Header
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from struct import pack, unpack

import MySQLdb

try:
	from Crypto.Cipher import AES
except ImportError:
	# Debian's python3-pycryptodome installs under the Cryptodome namespace
	from Cryptodome.Cipher import AES

logfile_name = "/var/log/exim4/hub-processed-mail.log"
logfile = None
logfilefd = -1

# Global config values
mysql_host = ''
mysql_user = ''
mysql_password = ''
mysql_db = ''
email_token_current_version = ''
email_token_encryption_key = b''
email_token_encryption_iv = b''
hubLongURL = ''
version = ''
mailfrom_email = ''
mailfrom_name = ''
site_name = ''
hubShortURL = ''
docroot = ''
webuser = 'www-data'

HUBZERO_CONF = '/etc/hubzero.conf'
HUBMAIL_GW_CONF = '/etc/hubmail_gw.conf'


"""
Load the configuration from /etc/hubzero.conf and the php config file /etc/hubmail_gw.conf
"""
def loadConfigurationValues():
	global mysql_host, mysql_user, mysql_password, mysql_db
	global email_token_current_version, email_token_encryption_key, email_token_encryption_iv
	global mailfrom_email, mailfrom_name, hubLongURL, hubShortURL, site_name, docroot, webuser

	data = {}
	config = configparser.RawConfigParser()
	config.read(HUBZERO_CONF)

	# some sites have this lowercase, others in uppercase
	section = config.defaults().get('site')
	if section is None and config.has_option('default', 'site'):
		section = config.get('default', 'site')

	docroot = config.get(section, 'documentroot').rstrip('/')
	if config.has_option(section, 'webuser'):
		webuser = config.get(section, 'webuser')

	## Load the entire file contents
	with open(HUBMAIL_GW_CONF, "r") as file_read:
		contents = file_read.read()

	## Dump all the var configuration values into a dictionary
	for m in re.finditer(r"\s*(?:public|var)\s+\$([a-zA-Z_0-9-]+)\s*=\s*([a-zA-Z_ *'\".0-9,:/@^!#&-]+)\s*;", contents):
		data[m.group(1)] = m.group(2).strip(" '\"\t")

	## Rip out the stuff we care about and set some globals
	mysql_host = data['host']
	mysql_user = data['user']
	mysql_password = data['password']
	mysql_db = data['db']
	mailfrom_name = data['fromname']
	mailfrom_email = data['mailfrom']
	site_name = data['sitename']
	hubLongURL = data['hubLongURL']
	hubShortURL = data['hubShortURL']

	## Get the current version info and break it out
	email_token_current_version = data['email_token_current_version']
	email_token_encryption_info = data['email_token_encryption_info_v' + email_token_current_version]

	pass_iv = email_token_encryption_info.split(",")
	email_token_encryption_key = pass_iv[0].strip().encode('ascii')
	email_token_encryption_iv = pass_iv[1].strip().encode('ascii')


"""
Get exclusive lock on the logfile, multiple instances of this code could run
concurrently, this logfile lock helps maintain order
"""
def openlog():
	global logfile
	global logfilefd

	start_time = time.time()

	## Acquire a lock to the logfd, spinlock till you get it
	while True:
		try:
			logfilefd = os.open(logfile_name, os.O_CREAT | os.O_APPEND | os.O_RDWR, 0o640)
			fcntl.flock(logfilefd, fcntl.LOCK_EX | fcntl.LOCK_NB)
			break

		except (OSError, IOError) as ex:
			if ex.errno != errno.EACCES and ex.errno != errno.EAGAIN:
				raise
			if logfilefd >= 0:
				os.close(logfilefd)
				logfilefd = -1
			if (time.time() - start_time) >= 30:
				raise Exception('Timeout waiting for logfd lock')
			time.sleep(1)

	## convert to more friendly file for use everywhere
	logfile = os.fdopen(logfilefd, 'a', encoding='utf-8', errors='replace')


"""
Log a message.
"""
def log(msg):
	timestamp = "[" + time.asctime() + "] "
	logfile.write(timestamp + str(msg) + "\n")
	logfile.flush()

def closelog():
	if logfile:
		logfile.close()


"""
 Create database connection.
"""
def db_connect():
	for x in range(0, 255):
		try:
			# MyISAM tables ignore transactions, but autocommit keeps writes from
			# being rolled back if the tables are ever converted to InnoDB
			db = MySQLdb.connect(charset='utf8mb4', host=mysql_host, user=mysql_user,
				passwd=mysql_password, db=mysql_db, autocommit=True)
			return db
		except Exception as ex:
			log("Exception in db_connect: \n" + str(ex) + "\n" + traceback.format_exc())
			time.sleep(1)

	raise Exception('Unable to connect to database ' + mysql_db + ' on ' + mysql_host)


"""
 MySQL helpers
"""
def mysql(c, cmd):
	try:
		c.execute(cmd)
		if getattr(c, '_warnings', 0):
			log("MySQL warning")
			log("SQL was: %s" % cmd)
		return c.fetchall()
	except MySQLdb.MySQLError as e:
		log("%s" % (e.args[1] if len(e.args) > 1 else e))
		log("SQL was: %s" % cmd)
		return ()
	except Exception:
		log("Some other MySQL exception.")
		log("SQL was: %s" % cmd)
	return ()

def mysql_act(c, cmd):
	try:
		c.execute(cmd)
		return ""
	except MySQLdb.MySQLError as e:
		return e.args[1] if len(e.args) > 1 else str(e)


"""
 Run a message through spamc. spamc passes the message through unchanged
 when spamd isn't running, and if spamc itself is missing we do the same.
"""
def spamCheck(emailbytes):
	try:
		proc = subprocess.Popen("spamc", shell=False, stdin=subprocess.PIPE,
			stdout=subprocess.PIPE, stderr=subprocess.PIPE)
	except OSError:
		log("spamc not found, skipping spam check")
		return emailbytes

	out, err = proc.communicate(emailbytes)
	if not out:
		log("spamc returned no output, using the original message")
		return emailbytes
	return out


"""
 Read the incoming message from stdin. Returns (bytes, text): bytes for the
 email parser (keeps 8bit bodies and attachments intact), text for logging
 and regex header checks.
"""
def readStdin():
	emailbytes = sys.stdin.buffer.read()
	return emailbytes, asText(emailbytes)

def asText(b):
	if isinstance(b, str):
		return b
	return b.decode('utf-8', 'replace')

def parseMessage(emailText):
	if isinstance(emailText, bytes):
		return email.message_from_bytes(emailText)
	return email.message_from_string(emailText)

def decodeHeader(value):
	if value is None:
		return None
	try:
		return str(email.header.make_header(email.header.decode_header(str(value))))
	except Exception:
		return str(value)

def _headerValue(s):
	# encode non-ascii header values (subjects with group or post titles, etc.)
	try:
		s.encode('ascii')
		return s
	except UnicodeEncodeError:
		return Header(s, 'utf-8')

def _formatAddress(name, address):
	return email.utils.formataddr((name, address), charset='utf-8')


"""

 Generally php creates the token and python just decrypts it, but since we
 gotta fire off our own email in responses in some cases, we got to
 duplicate the functionality here

 Type 1 of this email token has two single bytes, followed by 3 ints and a two byte hex hash.
 Note: most representations of this string are in hex, so you'll often have to double the values

 1     : describe the type of token (unencrypted)
 2     : describe the type of token (unencrypted)
 3-6   : userid of person who received email
 7-10  : id
 11-14 : timestamp of email (standard unix 32 bit timestamp)
 15-16	: first two bytes of a SHA-1 hash of the unencrypted token

 FYI '>' is to ignore 4 byte int alignment when packing

"""
def createEmailToken(version, action, userid, id):
	INPUT_STRING_BLOCKSIZE = 8

	currentTime = time.time()
	binaryString = pack(">III", int(userid), int(id), int(currentTime))

	# Hash the unencrypted hex version of the binary string
	# Include the unencrypted version and action bytes as well
	prefix = (base64.b16encode(pack(">B", int(version))) + base64.b16encode(pack(">B", int(action)))).decode('ascii').lower()
	hashedString = prefix + base64.b16encode(binaryString).decode('ascii').lower()
	hash = hashlib.sha1(hashedString.encode('ascii')).hexdigest().lower()

	binaryString = pack(">IIIH", int(userid), int(id), int(currentTime), int(hash[:4], 16))

	# Add PKCS7 padding before encryption (14 bytes + 2 bytes padding = one AES block)
	pad = INPUT_STRING_BLOCKSIZE - (len(binaryString) % INPUT_STRING_BLOCKSIZE)
	binaryString += bytes([pad]) * pad

	# Do the encode
	c = AES.new(email_token_encryption_key, AES.MODE_CBC, email_token_encryption_iv)
	encoded = c.encrypt(binaryString)

	# Add the unencrypted version number and action (in hex)
	return prefix + base64.b16encode(encoded).decode('ascii').lower()


"""
 Decryption routine for decoding the hub email token
 Returns a tuple:

 version(byte) action(byte) userid(int) id(int) timestamp(int)

 The token is 2 unencrypted bytes followed by one AES block. PHP's
 Hubzero\\Mail\\Token truncates its output to that first block, so only the
 first 14 decrypted bytes (3 ints and the 2 byte checksum) are meaningful.
"""
def decryptEmailToken(t):

	t = t.lower()

	# the version number and token types are unencrypted bytes on the front of the string
	version = t[0:2]
	tokenType = t[2:4]

	# token without the two unencrypted bytes (4 hex digits) at the beginning
	inputCipherText = base64.b16decode(t[4:36], True)

	# Do the decode
	c = AES.new(email_token_encryption_key, AES.MODE_CBC, email_token_encryption_iv)
	decoded = c.decrypt(inputCipherText)[:14]

	# calculate our hash of bytes 1-14 (include the version and tokenType bytes)
	textToHash = version + tokenType + base64.b16encode(decoded[:12]).decode('ascii').lower()
	hashValue = hashlib.sha1(textToHash.encode('ascii')).hexdigest()
	calculatedHash = base64.b16encode(decoded[12:14]).decode('ascii').lower()

	# compare our hash values to determine validity
	if calculatedHash != hashValue[:4]:
		raise Exception('Checksum error: ' + calculatedHash + " != " + hashValue[:4] + " s1:" + textToHash)

	userid, id, timestamp, hash = unpack(">iiiH", decoded)

	# if the timestamp is too old, throw exception.
	currenttime = time.time()
	validseconds = 30*24*60*60
	if (timestamp + validseconds < currenttime):
		raise Exception('Token expired ' + str(currenttime - (timestamp + validseconds)) + " seconds ago")

	return int(version, 16), int(tokenType, 16), userid, id, timestamp


"""
 Use python's email package to get info out of the message.
 Generally, an email is either 'multipart/alternative' (in which case it
 will have both a text and html subections representing different versions of
 the same message) or it will be a straight text
"""
def extractMessageFromEmail(emailText):

	msg = parseMessage(emailText)

	emailFromAddress = email.utils.parseaddr(msg['from'] or '')[1]
	emailToAddress = email.utils.parseaddr(msg['to'] or '')[1]
	textSubject = decodeHeader(msg['subject'])

	## Grab the text version of the email (walk() also covers nested multiparts,
	## e.g. multipart/mixed > multipart/alternative > text/plain)
	textEmail = ""
	for part in msg.walk():
		if part.is_multipart():
			continue
		if part.get_content_type() != 'text/plain' or part.get_filename():
			continue
		payload = part.get_payload(decode=True)
		if payload is None:
			continue
		charset = part.get_content_charset() or 'utf-8'
		try:
			textEmail = payload.decode(charset, 'ignore')
		except LookupError:
			textEmail = payload.decode('utf-8', 'ignore')
		break

	return textEmail, textSubject, emailFromAddress, emailToAddress

def getAttachments(emailText):
	msg = parseMessage(emailText)
	attachments = _getAttachments(msg)

	return attachments


def _getAttachments(msg_part):
	"""return a list of lists. Each sublist is [filename, content type, content bytes]
	"""

	attachments = []

	# i.e if message is not multipart, there are no attachments
	if not msg_part.is_multipart():
		return attachments

	for m in msg_part.get_payload():

		# for some reason some clients store versions of the message
		# as attachments, they have no filename. We don't want them
		filename = m.get_filename()

		if not filename:
			continue

		attachments.append([decodeHeader(filename).replace(" ", "_"), m.get_content_type(), m.get_payload(decode=True)])

	return attachments


def saveAttachments(attachments, path):

	#recursively create folders
	if not os.path.exists(path):
		os.makedirs(path)

	#save files
	for attach in attachments:
		with open(path + '/' + attach[0], "wb") as fob:
			fob.write(attach[2])


def saveAttachmentsToTempFiles(attachments):

	for a in attachments:
		log("saveAttachmentsToTempFiles filename=" + a[0])

		fileName, fileExtension = os.path.splitext(a[0])

		## our temp directory
		tempdir = "/tmp/hubemailattach"
		if not os.path.exists(tempdir):
			os.makedirs(tempdir)

		## to detect symbolic links in the file extension name from redirecting us
		filepath = tempdir + "/" + fileName + fileExtension
		if filepath != os.path.realpath(filepath):
			log("saveAttachmentsToTempFiles failure in os.path.realpath check for " + filepath)
			return 0

		# create a unique temp file
		fd, filename = tempfile.mkstemp(fileExtension, fileName + "-", tempdir)
		with os.fdopen(fd, "wb") as f:
			f.write(a[2] or b'')

		os.chmod(filename, 0o444)

		# Dump the complete temp filename into the attachments array for this entry, it will
		# be a new fourth list element
		a.append(filename)

	return 1


"""
 Virus-scan a file with clamscan. Returns True if a virus was found.
 clamscan isn't installed in development; log that and treat the file as clean.
"""
def virusDetected(filename):
	try:
		avProc = subprocess.Popen(["clamscan", "-i", "--no-summary", "--block-encrypted", filename],
			shell=False, stdout=subprocess.PIPE)
	except OSError:
		log("clamscan not found, skipping virus scan of " + filename)
		return False
	avProc.communicate()
	return avProc.returncode != 0


"""
 Copy a temp attachment into the web tree as the web user, via the sudo
 enabled filecopy.py. Returns (returncode, stdout, stderr).
"""
def copyFileAsWebUser(source, dest):
	fileCopyProc = subprocess.Popen(["sudo", "-u", webuser, "/usr/lib/hubzero/bin/mailproc/filecopy.py"],
		shell=False, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
	pout, perr = fileCopyProc.communicate((source + " " + dest).encode('utf-8'))
	return fileCopyProc.returncode, asText(pout), asText(perr)


"""
 Write new email header so additional mail processing knows we have
 already processed this support email.
"""
def writeProcessedHeader(emailText):

	## First blank line is the boundary between the header and body add our header there
	rv = emailText.replace("\n\n", "\nX-HubTokenProcessed: 1\n\n", 1)

	return rv


"""
 Send email - just a wrapper
"""
def sendEmail(toaddress, subject, messagetext, fromaddress = '', fromname = '', replytoaddress = '', envelope_from = '', additionalHeaders = None):

	## Build outgoing email
	msg = MIMEMultipart()

	## default from name and from address unless otherwise specified
	msg['From'] = _formatAddress(fromname or mailfrom_name, fromaddress or mailfrom_email)
	msg['Subject'] = _headerValue(subject)
	msg['To'] = toaddress
	msg['Date'] = email.utils.formatdate(localtime=True)
	msg['Message-ID'] = email.utils.make_msgid(domain=hubShortURL or None)

	if replytoaddress:
		msg['Reply-to'] = replytoaddress

	textmsg = MIMEText(messagetext, 'plain', 'utf-8')

	# add additional headers to the outgoing message
	if additionalHeaders is not None:
		for elem in additionalHeaders:
			msg[elem] = additionalHeaders[elem]

	msg.attach(textmsg)

	# catch SMTPConnectorErrors with code of 421, these get
	# thrown by conservatively set SMTP servers and the error is:
	# 'Too many concurrent SMTP connections from this IP address; please try again later'
	#
	# This section will retry until successful
	while True:
		try:
			server = smtplib.SMTP("localhost")

			# Make the envelope's return-path different from the from address used in the email headers.
			# This helps with bounce processing, SMTP servers will (usually) send bounces to the
			# return-path address
			server.sendmail(envelope_from or mailfrom_email, toaddress, msg.as_bytes())
		except smtplib.SMTPConnectError as e:
			if e.smtp_code == 421:
				time.sleep(random.randrange(2, 8))
				continue
			raise
		break

	server.quit()


"""
  Trying to strip out some of the reply text between our ~!~!~!~!~!~!~!~!~!~! delimiter
  and the reply from the user. Nearly all email readers insert text between the previous
  message text and your reply, usually something like "On 12/1/2011 dave wrote this:"
  or some other stuff.
"""
def cleanEmail(s):

	replyDelimiterRegEx = r'(.*?)(\~\!\~\!\~\!\~\!\~\!\~\!\~\!\~\!\~\!\~\!)(.*)'
	maxHeaderCheck = 15

	# common headers, also, make sure they are close to the lhs of the line to be safe
	RegExFilters = [r"^.{0,5}________________________________________",
	r"^.{0,5}--- On.*wrote:",
	r"^.{0,5}On.*wrote:",
	r"^.{0,5}[Dd]ate:.*20[0-9]{2}.*",
	r"^.{0,5}[Ff]rom:.*@.*",
	r"^.{0,5}On .*wrote:",
	r"^.{0,5}[Ss]ent:.*",
	r"^.{0,5}[Ss]ubject:.*",
	r"^.{0,5}[Tt]o:.*",
	r"^>"]

	matchObj = re.search(replyDelimiterRegEx, s, re.M | re.S)

	if matchObj:
		reply = matchObj.group(1)
		cleanedReplyList = []

		# attempt to remove more junk, read email backwards to remove some reply headers
		firstLegitLineIndexFromEnd = 0
		lc = 0

		for line in reversed(reply.splitlines()):
			lc += 1

			# For the first 15 lines, first line that isn't header and isn't a blank line is the end of our legit email
			if lc < maxHeaderCheck:
				matchFound = False

				for regex1 in RegExFilters:
					if re.search(regex1, line, re.S):
						matchFound = True
						break

				if not matchFound and line.strip() and firstLegitLineIndexFromEnd == 0:
					firstLegitLineIndexFromEnd = lc

			# if we found the first legit line, append all remaining lines to a list to construct a clean email
			if firstLegitLineIndexFromEnd != 0 or lc > maxHeaderCheck:
				cleanedReplyList.append(line)

		cleanedReplyList.reverse()
		return '\n'.join(cleanedReplyList)

	else:
		# If we can't find our ~!~!~!~!~!~!~!~!~!~! delimiter, just return the whole message
		return s

"""
  Grab joomla config parameter from the database for specified component
"""
def grabComponentParameter(componentName, parameterName):

	# Lookup database row for this component
	db = db_connect()
	cursor = db.cursor()
	sql  = "SELECT jc.`params` "
	sql += "FROM jos_components jc "
	sql += "WHERE jc.`name` = %s "
	cursor.execute(sql, (componentName,))
	rs = cursor.fetchone()
	cursor.close()
	db.close()

	if not rs or not rs[0]:
		return ""

	# params are newline delimited
	paramsDict = {}
	for item in rs[0].split("\n"):

		if "=" in item: # This prevents us from splitting a blank or misformatted line

			# each parameter is in format parm=1234
			key, value = item.split("=", 1)

			if len(key) > 1:
				paramsDict[key] = value

	return paramsDict.get(parameterName, "")


"""
 CMS 2.x stores dates in UTC (pre-1.2 hubs used local time; no longer supported)
"""
def getCurrentTime():
	return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


"""
 Get the CMS version string from the document root (replaces hubzero-python's
 hubzero.config.webconfig.getCMSversion)
"""
def getCMSversion(document_root = None):
	document_root = (document_root or docroot).rstrip('/')

	candidates = [
		(document_root + "/core/bootstrap/app.php", r"HVERSION['\"]+\s*,\s*['\"]+\s*(.*?)\s*['\"]+"),         # 2.2+
		(document_root + "/core/bootstrap/version.php", r"HVERSION['\"]+\s*,\s*['\"]+\s*(.*?)\s*['\"]+"),     # 2.1.1
		(document_root + "/vendor/hubzero/framework/src/Version/Version.php", r"VERSION\s*=\s*['\"]+\s*(.*?)\s*['\"]+"),
		(document_root + "/core/libraries/cms.php", r"HVERSION['\"]+\s*,\s*['\"]+\s*(.*?)\s*['\"]+"),
		(document_root + "/libraries/cms.php", r"HVERSION['\"]+\s*,\s*['\"]+\s*(.*?)\s*['\"]+"),
	]

	for fileName, regex in candidates:
		if os.path.isfile(fileName):
			with open(fileName, 'r', errors='replace') as f:
				m = re.search(regex, f.read(), re.MULTILINE)
			if m:
				return m.group(1)

	return None


"""
 Compare dotted version strings, e.g. versionAtLeast("2.4.1", "1.2.2") -> True
 (replaces distutils.version.StrictVersion, removed in Python 3.12)
"""
def versionAtLeast(v, minimum):
	def parts(s):
		return [int(p) for p in re.findall(r'\d+', s or '0')]
	return parts(v) >= parts(minimum)


"""
 Log an exception from a gateway script's main body and exit 1. exim logs only
 one line of a transport's stderr, so newlines are replaced with a literal \\n.
"""
def logExceptionAndExit(ex):
	exceptionMsg = "\nException Encountered:\n" + str(ex) + "\n" + traceback.format_exc()
	exceptionMsgNewlinesStripped = exceptionMsg.replace("\n", "\\n")
	try:
		log(exceptionMsgNewlinesStripped)
	except Exception:
		pass
	sys.stderr.write(exceptionMsgNewlinesStripped)
	sys.exit(1)
