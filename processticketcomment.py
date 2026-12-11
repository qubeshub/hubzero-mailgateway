#!/usr/bin/env python3
# @package      hubzero-mailgateway
# @file         processticketcomment.py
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

# Python 3 port. exim pipes replies to htc-<token>@<hub> addresses here; the
# reply is added as a comment on the support ticket.

import html
import os
import re
import sys

import mailproc

"""
 Need to support multiple versions of the jos_support_tickets table schema
"""
def updateTicketStatusMultSchemas(ticketID):

	# change status to 0 (new), open to 1 (in some cases), and clear resolved values of ticket
	db = mailproc.db_connect()
	cursor = db.cursor()
	sql = "SELECT count(1) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'jos_support_tickets' AND COLUMN_NAME = 'open'"
	cursor.execute(sql)
	rs = cursor.fetchone()

	if rs[0] == 1:
		sql  = "update jos_support_tickets set status = 0, open = 1, resolved=\"\" where id = %s"
	else:
		sql  = "update jos_support_tickets set status = 0, resolved=\"\" where id = %s"

	cursor.execute(sql, (ticketID,))
	mailproc.log("Updated ticketID " + str(ticketID) +  " status from unresolved to open")
	cursor.close()
	db.close()


"""
 if necessary, reopen ticket based on previous state

 Note, if changed from a fixed state, the resolved column needs to be set to blank.
 Didn't make this a general change function because I figured we'd never be closing
 tickets via email. Also need to insert comment reflecting status/resolution changes
"""
def setTicketToOpenStatus(ticketID, originalStatus, originalResolved, username):

	changelog = ""

	# if ticket was set to any resolved status
	if originalResolved:

		updateTicketStatusMultSchemas(ticketID)

		# insert comments to record status change
		changelog = "<ul>"
		changelog += "<li>Comment submitted via email modified status of this ticket</li>"
		changelog += "<li>Reopening ticket, <strong>resolution</strong> changed from " + str(originalResolved) + " to <em>[unresolved]</em></li>"
		changelog += "<li><strong>status</strong> set to <em>Open</em></li>"
		changelog += "</ul>"

		mailproc.log("Ticket set to new/open")

	# ticket was awaiting user action
	elif originalStatus == 2:

		# change status to 1 (accepted), open to 1, and clear resolved values of ticket
		db = mailproc.db_connect()
		cursor = db.cursor()
		sql  = "update jos_support_tickets set status = 1, open = 1, resolved=\"\" where id = %s"
		cursor.execute(sql, (ticketID,))
		mailproc.log("Updated ticketID " + str(ticketID) +  " status to open")
		cursor.close()
		db.close()

		changelog = "<ul>"
		changelog += "<li>Comment submitted via email modified status of this ticket</li>"
		changelog += "<li><strong>status</strong> set to <em>accepted</em></li>"
		changelog += "</ul>"

		mailproc.log("Ticket set from waiting to accepted")

	else:
		mailproc.log("Ticket not resolved, no need to change")
		return ""

	return changelog


#=============================================================================
# Main
#=============================================================================

mailproc.openlog()

try:
	mailproc.log("Email processing started")
	mailproc.log("processticketcomment.py started")

	mailproc.loadConfigurationValues()

	# read email
	emailbytes, emailtext = mailproc.readStdin()

	## log the entire email
	mailproc.log("Raw Incoming Email Start>>>" + emailtext + "<<<Raw Incoming Email End\n")

	# send to spamc process to test for spam
	# spamc will alter email by adding headers to it indicating spam likelihood
	mailproc.log("Length of emailtext=" + str(len(emailbytes)))
	mailproc.log("Checking for spam...")
	emailbytes = mailproc.spamCheck(emailbytes)
	emailtext = mailproc.asText(emailbytes)

	# Spamassassin will insert this extended header in SPAM
	match = re.search("X-Spam-Status: Yes", emailtext, flags=re.M | re.S)

	if match:
		mailproc.log("Rejected as SPAM or spamc processing error, not processed")
		mailproc.log("Start spamc returned message >>>" + emailtext + "<<< End spamc returned message")
	else:

		mailproc.log("SPAM check OK, we're clean")

		# Grab text only version of email
		emailbody, emailsubject, emailFromAddress, emailToAddress = mailproc.extractMessageFromEmail(emailbytes)

		emailbody = mailproc.cleanEmail(emailbody)

		# See if email is from myself (infinite loops bad)
		if emailFromAddress != mailproc.mailfrom_email:

			# Get the token from the To (it will be in the form htc-XXX@somehub.org.
			# We need the XXX part
			match = re.search('htc-(([a-fA-F0-9])+)@', emailToAddress, flags=re.M | re.S)

			if match:
				hubtoken = match.group(1)
			else:
				hubtoken = ''

			# Decrypt the hubtoken
			mailproc.log("Decrypting hubtoken(" + hubtoken + ")")
			version, tokenType, userid, ticketID, timestamp = mailproc.decryptEmailToken(hubtoken)

			# Look up info for the ticket
			db = mailproc.db_connect()
			cursor = db.cursor()
			sql = "select t.id, t.summary, t.created, ju_creator.email, ju_creator.id, ju_owner.email, ju_owner.id, t.status, t.resolved "
			sql += "from jos_support_tickets t "
			sql += "left join jos_users ju_creator on (ju_creator.username = t.login) "
			sql += "left join jos_users ju_owner on (ju_owner.id = t.owner) "
			sql += "where t.id = %s"
			cursor.execute(sql, (ticketID,))
			row = cursor.fetchone()

			if not row:
				raise Exception("Cannot obtain info for jos_support_tickets with ID " + str(ticketID))

			ticketid, summary, createdDate, creatorEmail, creatorUserID, ownerEmail, ownerUserID, ticketStatus, ticketResolved = row

			message = "~!~!~!~!~!~!~!~!~!~!" + "\r\n"
			message += "Message from " + mailproc.hubLongURL + " / Ticket #" + str(ticketid) + "\r\n"
			message += "You can reply to this message, but be sure to include your reply text above this area." + "\r\n\r\n"

			message += "----------------------------\r\n"
			message += "TICKET: " + str(ticketid) + "\r\n"
			message += "SUMMARY: " + html.escape(summary or '', quote=False) + "\r\n"
			message += "CREATED: " + str(createdDate) + "\r\n"
			message += "CREATED BY: " + str(creatorEmail) + "\r\n"
			message += "----------------------------\r\n\r\n"
			message += "A comment has been posted to Ticket # " + str(ticketid) + " by email from <" + emailFromAddress + ">\r\n"
			message += emailbody + "\r\n\r\n"
			message += mailproc.hubLongURL  + "/support/ticket/" + str(ticketid) + "\r\n\r\n"

			subject = mailproc.site_name + " Support, Ticket #" + str(ticketID) + " comment"

			def notify(address, notifyUserID, who):
				# generate a token for them to respond via email if they wish
				newtoken = mailproc.createEmailToken('01', '01', notifyUserID, ticketid)
				mailproc.log("Emailing ticket " + who + " " + address)
				mailproc.sendEmail(address,
					subject,
					message,
					mailproc.mailfrom_email,
					mailproc.mailfrom_name,
					"htc-" + newtoken + "@" + mailproc.hubShortURL)

			# send email to ticket owner and creator
			if ownerUserID is not None:
				notify(ownerEmail, ownerUserID, "owner")

			if creatorUserID is not None:
				notify(creatorEmail, creatorUserID, "creator")

			### send email to any watchers, but check to see if the watcher's table is there, it isn't in every hub
			sql = "SELECT count(1) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'jos_support_watching'"
			cursor.execute(sql)
			rs = cursor.fetchone()

			if rs[0] == 1:
				sql = "select ju.email, ju.id "
				sql += "from jos_support_watching w "
				sql += "join jos_users ju on (ju.id = w.user_id) "
				sql += "where w.ticket_id = %s"
				cursor.execute(sql, (ticketID,))

				for watcherEmail, watcherUserID in cursor.fetchall():
					notify(watcherEmail, watcherUserID, "watcher")

			# Record what we did for the comment on the ticket
			changelog = "<ul class=\"email-in-log\"><li>Comment submitted via email from " + emailFromAddress + "</li></ul>"

			if creatorEmail is not None:
				changelog += "<ul class=\"email-out-log\"><li>E-mailed ticket creator " + str(creatorEmail) + " </li></ul>"

			if ownerEmail is not None:
				changelog += "<ul class=\"email-out-log\"><li>E-mailed ticket owner " + str(ownerEmail) + " </li></ul>"

			# look up some user info
			username = '<non-hub user>'
			if userid > 0:
				cursor.execute("select u.username from jos_users u where u.id = %s", (userid,))
				for row in cursor.fetchall():
					username = row[0]

			# update ticket status, then return string to insert comment documenting changes
			changelog += setTicketToOpenStatus(ticketID, ticketStatus, ticketResolved, username)

			# insert the ticket comment
			sql  = "INSERT INTO jos_support_comments (ticket, comment, created, created_by, changelog, access) "
			sql += "VALUES( %s, %s, %s, %s, %s, %s )"
			data = (ticketID, emailbody, mailproc.getCurrentTime(), userid, changelog, 0)
			cursor.execute(sql, data)
			commentid = cursor.lastrowid
			mailproc.log("Inserted email ticket comment (" + str(commentid) +  ") into database")

			# get the attachments from email
			mailproc.log("Scanning for attachments")
			attachments = mailproc.getAttachments(emailbytes)

			# process accepted attachments
			if attachments:

				mailproc.log("Processing attachments")

				# save all the attachments to temp files in file system. After this call
				# each attachment list has four entries:
				# 0 filename, 1 content type, 2 binary content, 3 location of temp file
				if not mailproc.saveAttachmentsToTempFiles(attachments):
					mailproc.log("saveAttachmentsToTempFiles detected a problem with a os.path.realpath")

				# Scan the temp filenames for viruses
				mailproc.log("Checking for viruses in the accepted attachments...")
				virusDetected = False

				for attach in attachments:
					mailproc.log("temp attachment filename:" + attach[3])

					if mailproc.virusDetected(attach[3]):
						mailproc.log("Virus detected in attachment " + attach[3] + " - aborting processing of all attachments")
						virusDetected = True
						break
					else:
						mailproc.log("no virus reported for " + attach[3])

				if not virusDetected:
					mailproc.log("No viruses detected in any attachments")

					# save attachments in database, they're just links on the ticket comment
					attach_text = ""

					for attach in attachments:

						# use the temp filename (it's unique) to prevent multiple files
						# with same name from overwriting each other
						dname, fname = os.path.split(attach[3])

						sql_attach = "INSERT INTO jos_support_attachments(ticket ,filename) VALUES( %s, %s)"
						cursor.execute(sql_attach, (ticketid, fname))

						attach_text += "\n" + '{attachment#%d}' % cursor.lastrowid

					# add attachments to end of ticket comment
					mailproc.log("Updating ticket with attachment information")
					sql_update = "UPDATE `jos_support_comments` SET `comment`= CONCAT(`comment`, %s) WHERE id=%s"
					cursor.execute(sql_update, (attach_text, commentid))

					# path to save attachments - based on ticket id
					path = mailproc.docroot + '/app/site/tickets/%d' % ticketID

					# copy files from their temp locations to their permanent home via a sudo enabled python script
					for attach in attachments:
						dname, fname = os.path.split(attach[3])

						destFileName = str(path + "/" + fname)
						mailproc.log("Copying ticket attachment to " + destFileName)

						rc, pout, perr = mailproc.copyFileAsWebUser(attach[3], destFileName)

						if rc:
							mailproc.log("Error copying files, filecopy.py returned: " + str(rc))
							mailproc.log(perr)
						else:
							mailproc.log("filecopy.py return=" + str(rc) + " Process output: " + pout)

					# delete temp files
					for attach in attachments:
						mailproc.log("Removing temp file " + attach[3])
						os.remove(attach[3])

				else:
					# append info to ticket comment indicating error with attachments
					sql_update = "UPDATE `jos_support_comments` SET `comment`= CONCAT(`comment`, %s) WHERE id=%s"
					update_data = ("\n\nWARNING: Virus detected in attachment, contact site administrator for further information", commentid)
					cursor.execute(sql_update, update_data)

			else:
				mailproc.log("No accepted attachments found")

			cursor.close()
			db.close()
			mailproc.log("Email processing completed")

	sys.exit(0)

except SystemExit:
	raise
except Exception as ex:
	mailproc.logExceptionAndExit(ex)
finally:
	mailproc.closelog()
