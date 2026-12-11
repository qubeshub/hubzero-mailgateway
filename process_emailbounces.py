#!/usr/bin/env python3
# @package      hubzero-mailgateway
# @file         process_emailbounces.py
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

# Python 3 port. exim pipes bounces sent to hubmail-bounces*@<hub> here; they
# are recorded in jos_email_bounces.

import re
import sys

import mailproc

#=============================================================================
# Main
#=============================================================================

mailproc.openlog()

try:
	# load config
	mailproc.loadConfigurationValues()

	## read email
	emailbytes, emailtext = mailproc.readStdin()

	## log the entire email
	mailproc.log("\nprocess_emailbounces.py\n")
	mailproc.log("\nRaw Incoming Email Start\n" + emailtext + "\nRaw Incoming Email End\n")

	## Grab text only version of email
	emailbody, emailsubject, emailFromAddress, emailToAddress = mailproc.extractMessageFromEmail(emailbytes)

	## send to spamc process to test for spam
	mailproc.log("Length of emailtext=" + str(len(emailbytes)))
	mailproc.log("Checking for spam...")
	emailtext = mailproc.asText(mailproc.spamCheck(emailbytes))

	## check for spam, spamc will alter email by adding headers to it indicating spam likelihood
	mailproc.log("\nStart spam checked email\n" + emailtext + "\nEnd Spam check\n")

	## Spamassassin will put this extended header in SPAM
	match = re.search("X-Spam-Status: Yes", emailtext, flags=re.M | re.S)

	if match:
		mailproc.log("\nRejected as SPAM, not processed\n")
	else:
		if not emailbody:
			emailbody = '<empty>'

		# we ended up in an infinite loop once, 250k tickets gave birth to this check
		if emailFromAddress != mailproc.mailfrom_email:

			# The original message's headers are included in the body of the bounce.
			# Search the whole message, since many bounces carry them as a
			# message/rfc822 or text/rfc822-headers part rather than in text/plain.
			def find(header):
				m = re.search("^" + header + ": (.*)$", emailbody, flags=re.M) or re.search("^" + header + ": (.*)$", emailtext, flags=re.M)
				return m.group(1).strip() if m else ''

			component = find("X-Component")
			componentObject = find("X-Component-Object")
			componentObjectId = find("X-Component-ObjectId")
			realToAddress = find("To")

			if not component:
				mailproc.log("No X-Component header found in bounce, not recording it")
			else:
				## Do a database insert into the jos_email_bounces table
				db = mailproc.db_connect()
				cursor = db.cursor()

				sql =  "insert into jos_email_bounces "
				sql += "(email, component, object, object_id, reason, date) "
				sql += "values( %s, %s, %s, %s, %s, %s) "

				data = (
					realToAddress,
					component,
					componentObject,
					componentObjectId,
					emailbody,
					mailproc.getCurrentTime()
					)

				cursor.execute(sql, data)
				mailproc.log("Recorded bounce for " + realToAddress)

				cursor.close()
				db.close()

except Exception as ex:
	# don't bounce the bounce; log and exit 0
	import traceback
	mailproc.log("\nException Encountered:\n" + str(ex) + "\n" + traceback.format_exc())
finally:
	mailproc.closelog()
